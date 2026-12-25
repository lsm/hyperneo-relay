import CryptoKit
import Foundation

private let resendAfter = Duration.seconds(5)
private let certificateEvery = Duration.seconds(12 * 3_600)
private let moveBefore: Int64 = 60
private let certificateFrame = Data([3])
// After the network returns: how often a node may be dialed, and how long a dial from before may still take.
private let redialAfter = Duration.seconds(1), staleDialFor = Duration.seconds(2)
private let askAfter = Duration.seconds(5), askAtMostAfter = Duration.seconds(60)
private let pairsPerAsk = 32
private let pendingWindowEvery = 10, pendingWindows = 50
private let waitAgainAfter = Duration.seconds(30)
private let ticketLifetime = Duration.seconds(600), inviteLifetime = Duration.seconds(1_200)

private func expiry(_ certificate: Data) -> Int64 { int64(certificate, at: 137) }

private struct RouteMessage: Codable {
    var type: String
    var code: String?
    var certificate: String?, record: String?, eCertificate: String?, pCertificate: String?, credentialID: String?
    var ticket: String?
    var notAfter: Int64?, eNotAfter: Int64?, pNotAfter: Int64?

    enum CodingKeys: String, CodingKey {
        case type, code, certificate, record, ticket
        case eCertificate = "e_cert", pCertificate = "p_cert", credentialID = "credential_id"
        case notAfter = "not_after", eNotAfter = "e_not_after", pNotAfter = "p_not_after"
    }

    var text: URLSessionWebSocketTask.Message { .string(String(decoding: try! JSONEncoder().encode(self), as: UTF8.self)) }
}

/// A control message to repeat until the node confirms it. A stalled one no longer carries the pair.
private class Request {
    /// When to send it again. Nil until it is first sent.
    var sendAt: ContinuousClock.Instant?
    var stalled = false
    /// The node's errors do not name a request. One is refused if it is still unconfirmed when its resend is
    /// due and the node has answered `certificate_invalid` since the last send.
    var invalid = false, refused = false

    func confirm() { (stalled, invalid, refused) = (false, false, false) }
}

private struct CoreReply: Decodable {
    let code: String?, certificate: String?, certificates: [String?]?

    init(_ response: (status: Int, body: Data)) throws {
        self = try JSONDecoder().decode(Self.self, from: response.body)
        guard 200..<300 ~= response.status else { throw RelayError.rejected(code ?? "") }
    }
}

private final class Link: Request {
    let id: Data, signingKey: Data, socket: RelaySocket
    /// The expiry of this endpoint's certificate on the node.
    var notAfter: Int64
    /// The highest node-list sequence this node was asked for.
    var sought: UInt64 = 0

    init(_ node: RelayNode, _ socket: RelaySocket, notAfter: Int64) {
        (id, signingKey, self.socket, self.notAfter) = (node.id, node.signingKey, socket, notAfter)
    }

    func send(_ message: RouteMessage) { socket.enqueue(message.text) }
}

private final class Route: Request {
    let link: Link
    /// The certificate expiries the node confirmed. Zero until it routes the pair.
    var e: Int64 = 0, p: Int64 = 0
    var evidence: RelayAcknowledgement?

    init(_ link: Link) { self.link = link }

    var selectable: RelayRoute {
        RelayRoute(nodeID: link.id, signingKey: link.signingKey, evidence: evidence.map { [$0] } ?? [])
    }
}

private final class Pair {
    let record: Data, peer: Data, peerKey: Data, isE: Bool
    /// When the saved peer certificate expires, or 0 if it does not verify.
    var validUntil: Int64 = 0
    /// When this pair was last asked about, and whether E has heard P since.
    var askedAt: ContinuousClock.Instant?, heard = false
    let save: @Sendable (Data) throws -> Void, send: @Sendable (Data) -> Void
    let routed: @Sendable (Data) -> Void, receive: @Sendable (Data, RelayKind, Data) -> Void
    let opening: @Sendable () -> Data?
    var peerCertificate: Data, selection: RelayNodeSelection, routes: [Data: Route] = [:]
    /// The nodes the pair wants, and when to repeat a `route` that went out before the node was ready.
    var wanted: Set<Data> = [], repeatAt: [Data: ContinuousClock.Instant] = [:]
    /// When this end's certificate goes to the peer next, and whether the peer confirmed the last one.
    var certificateAt: ContinuousClock.Instant?, acknowledged = false

    var active: [Route] { routes.values.filter { $0.e != 0 && !$0.stalled && !$0.link.stalled } }

    init(record: Data, peer: Data, peerKey: Data, isE: Bool, peerCertificate: Data, save: @escaping @Sendable (Data) throws -> Void,
         send: @escaping @Sendable (Data) -> Void, routed: @escaping @Sendable (Data) -> Void,
         receive: @escaping @Sendable (Data, RelayKind, Data) -> Void, opening: @escaping @Sendable () -> Data?) {
        (self.record, self.peer, self.isE, self.peerCertificate) = (record, peer, isE, peerCertificate)
        self.peerKey = peerKey
        (self.save, self.send, self.routed, self.receive, self.opening) = (save, send, routed, receive, opening)
        selection = RelayNodeSelection(credentialID: record.prefix(32))
    }
}

/// A node matched both ends of a pending pairing. The ticket and the redeemer's certificate are verified.
struct RelayPendingMatch: Sendable {
    let nodeID: Data, ticket: Data, certificate: Data
}

private struct Pending {
    let startedAt: ContinuousClock.Instant
    var endsAt: ContinuousClock.Instant
    /// The redeemer's ticket. The inviter has none and waits for a match.
    let ticket: Data?
    /// The redeemer's first pairing message. It follows every `route_pending`, since the node may have
    /// forgotten the pairing since the last one.
    var message1: Data?
    var onMatch: @Sendable (RelayPendingMatch) -> Void = { _ in }
    let receive: PendingReceive, onEnd: @Sendable () -> Void
    var waits: [Data: Wait] = [:]

    /// When to send the wait again on a connected node, and the pairing message to repeat there.
    struct Wait {
        var sendAt: ContinuousClock.Instant
        var message: (envelope: Data, sendAt: ContinuousClock.Instant)?
    }
}

/// Takes an envelope and returns whether it was part of the pairing.
typealias PendingReceive = @Sendable (_ nodeID: Data, _ kind: RelayKind, _ envelope: Data) -> Bool

/// Keeps one endpoint's node connections and routes its pairs on them, through certificate
/// renewals at either end. Give each endpoint one instance and call `close()` when done.
public actor RelayRoutes {
    nonisolated let store: RelayListStore
    let signer: Curve25519.Signing.PrivateKey
    nonisolated let dialing: RelayDialing
    private let onEnvelope: @Sendable (_ nodeID: Data, _ envelope: Data) -> Void
    private(set) var certificate: Data
    private var links: [Data: Link] = [:], pairs: [Data: Pair] = [:], pending: [Data: Pending] = [:]
    private var dials: [Data: Task<Void, Never>] = [:], dialAt: [Data: ContinuousClock.Instant] = [:]
    private var dialedAt: [Data: ContinuousClock.Instant] = [:]
    /// Nodes whose dial or connection began before the network returned. When it ends, the next one does not wait.
    private var stale: Set<Data> = []
    private var timer: Task<Void, any Error>?
    private var closed = false
    private let core: RelayCoreClient?, onRevoked: @Sendable () -> Void
    private var validUntil: Int64 = 0
    /// Whether each node that answered a dial, or let it fail, refused this end's current certificate.
    private var refusals: [Data: Bool] = [:]
    /// Nodes that got early messages and have not answered `ready` since.
    private var early: Set<Data> = []
    private var asking: Task<Void, Never>?, askedAt: ContinuousClock.Instant?, askGap = Duration.zero, revoked = false

    /// `onEnvelope` takes each envelope in the order its node sent it. Return quickly: the routes wait for it.
    /// With `core`, a client the routes keep for themselves, they renew this end's certificate and fetch its
    /// peers' when the saved ones no longer work. `onRevoked` runs if the core says this endpoint is revoked,
    /// which is final: the routes then make no more core requests.
    public init(store: RelayListStore, certificate: Data, signedBy signer: Curve25519.Signing.PrivateKey,
                core: sending RelayCoreClient? = nil, onRevoked: @escaping @Sendable () -> Void = {},
                onEnvelope: @escaping @Sendable (_ nodeID: Data, _ envelope: Data) -> Void) {
        self.init(store: store, certificate: certificate, signedBy: signer, core: core, onRevoked: onRevoked,
                  dialing: RelayDialing(), onEnvelope: onEnvelope)
    }

    public init(store: RelayListStore, certificate: Data, signedBy signer: Curve25519.Signing.PrivateKey,
         core: sending RelayCoreClient? = nil, onRevoked: @escaping @Sendable () -> Void = {}, dialing: RelayDialing,
         onEnvelope: @escaping @Sendable (_ nodeID: Data, _ envelope: Data) -> Void) {
        (self.core, self.onRevoked) = (core, onRevoked)
        self.store = store
        self.certificate = certificate
        self.signer = signer
        self.dialing = dialing
        self.onEnvelope = onEnvelope
        validUntil = Self.validity(certificate, in: store)
        store.watchers.withLock { $0[ObjectIdentifier(self)] = { [weak self] in await self?.update() } }
    }

    /// Routes the pair of this 224-byte active record. `peerKey` is the peer's pinned X25519 key.
    /// `savePeerCertificate` stores the peer's renewed certificate; the receipt for one from the peer goes out
    /// once it returns. It may also come from the core, so it is never a sign that the peer is online. `send`
    /// takes one session-layer frame for the peer. Drop the frame when there is no session; it is sent again.
    public func addPair(record: Data, peerCertificate: Data, peerKey: Data,
                        savePeerCertificate: @escaping @Sendable (Data) throws -> Void,
                        send: @escaping @Sendable (Data) -> Void) throws {
        try addPair(record: record, peerCertificate: peerCertificate, peerKey: peerKey,
                    savePeerCertificate: savePeerCertificate, send: send, routed: { _ in }, receive: { _, _, _ in })
    }

    /// Also calls `routed` when a node newly routes the pair, and `receive` with the payload of each envelope
    /// from the peer. The payload is not authenticated. `opening` returns the envelope to send as soon as a node may
    /// route the pair, before it says so.
    func addPair(record: Data, peerCertificate: Data, peerKey: Data,
                 savePeerCertificate: @escaping @Sendable (Data) throws -> Void,
                 send: @escaping @Sendable (Data) -> Void, routed: @escaping @Sendable (_ nodeID: Data) -> Void,
                 receive: @escaping @Sendable (_ nodeID: Data, _ kind: RelayKind, _ payload: Data) -> Void,
                 opening: @escaping @Sendable () -> Data? = { nil }) throws {
        let e = record.dropFirst(32).prefix(32), p = record.dropFirst(64).prefix(32), own = certificate.prefix(32)
        let peer = own == e ? p : e
        guard record.count == 224, own == e || own == p, peerCertificate.prefix(32) == peer else {
            throw RelayError.invalidMessage
        }
        let pair = Pair(record: record, peer: peer, peerKey: peerKey, isE: own == e, peerCertificate: peerCertificate,
                        save: savePeerCertificate, send: send, routed: routed, receive: receive, opening: opening)
        pair.validUntil = Self.validity(peerCertificate, in: store)
        pairs[record.prefix(32)] = pair
        update()
    }

    /// Waits on the nodes for the peer that redeems this credential, for up to 20 minutes. Call it as soon as the
    /// core issues the credential, before showing it. `onMatch` runs for each node that matches, again if the peer
    /// reconnects there, and `onEnd` if the time runs out.
    func awaitPending(credentialID: Data, onMatch: @escaping @Sendable (RelayPendingMatch) -> Void,
                      receive: @escaping PendingReceive = { _, _, _ in false }, onEnd: @escaping @Sendable () -> Void = {}) {
        let now = dialing.now()
        pending[credentialID] = Pending(startedAt: now, endsAt: now + inviteLifetime, ticket: nil, onMatch: onMatch,
                                        receive: receive, onEnd: onEnd)
        update()
    }

    /// Meets the inviter on the nodes. Pass the ticket from the redemption, and its operation's `firstSentAt`, as
    /// soon as it returns. Throws `RelayCoreError` if the ticket does not verify or names another redeemer.
    func routePending(ticket: Data, firstSentAt: ContinuousClock.Instant, message1: Data? = nil,
                      receive: @escaping PendingReceive = { _, _, _ in false },
                      onEnd: @escaping @Sendable () -> Void = {}) throws {
        let body = try store.verifyTicket(ticket)
        guard body.dropFirst(64).prefix(32) == certificate.prefix(32) else { throw RelayCoreError.identity }
        // The ticket was issued before this call, so this outlasts it whatever the wall clock says.
        pending[body.prefix(32)] = Pending(startedAt: firstSentAt, endsAt: dialing.now() + ticketLifetime,
                                           ticket: ticket, message1: message1, receive: receive, onEnd: onEnd)
        update()
    }

    /// Stops a pending pairing that finished or was abandoned.
    func endPending(credentialID: Data) {
        pending[credentialID] = nil
        update()
    }

    /// Sends a pairing message now and every 5 seconds, in place of the last one, on this node or on every one
    /// that holds the wait. Nil only stops the last one.
    func keepSending(_ envelope: Data?, credentialID: Data, nodeID: Data? = nil) {
        let now = dialing.now()
        for id in pending[credentialID]?.waits.keys.filter({ nodeID == nil || $0 == nodeID }) ?? [] {
            pending[credentialID]?.waits[id]?.message = envelope.map { ($0, now) }
        }
        update()
    }

    /// Sends an envelope once.
    func send(_ envelope: Data, on nodeID: Data) { links[nodeID]?.socket.enqueue(.data(envelope)) }

    /// Installs this endpoint's renewed certificate on every node and sends it to every peer.
    public func renew(_ renewed: Data) throws {
        guard renewed.prefix(32) == certificate.prefix(32) else { throw RelayCoreError.identity }
        guard expiry(renewed) > expiry(certificate) else { return }
        certificate = renewed
        validUntil = Self.validity(renewed, in: store)
        refusals = [:]
        for link in links.values { link.sendAt = nil }
        for pair in pairs.values {
            pair.certificateAt = nil
            for route in pair.routes.values { route.sendAt = nil }
        }
        update()
    }

    /// Call when the network returns, or the device moves to another one. Nodes without a connection are
    /// dialed at once, and pairs waiting for a peer's certificate ask the core without the longer delays. A
    /// connection that is still open stays; if it then ends, its node is dialed again at once.
    public func networkReturned() {
        askGap = .zero
        for (id, at) in dialedAt {
            let dial = dials[id]
            if dial != nil || links[id] != nil { stale.insert(id) } else { dialAt[id] = at + redialAfter }
            // A dial made on the old network may get no answer until its timeout.
            if let dial {
                Task {
                    try? await dialing.clock.sleep(for: staleDialFor)
                    if dials[id] == dial { dial.cancel() }
                }
            }
        }
        update()
    }

    /// The nodes that route this pair now, and whether recent evidence shows each works both ways. An envelope
    /// sent on one reaches the peer if it is connected there.
    public func routes(for credentialID: Data)
        -> [(nodeID: Data, twoWay: Bool, send: @Sendable (_ envelope: Data) -> Void)]
    {
        let now = dialing.now()
        return (pairs[credentialID]?.active ?? []).map { route in
            let socket = route.link.socket
            return (route.link.id, route.selectable.twoWayUntil(now) != nil, { socket.enqueue(.data($0)) })
        }
    }

    /// Reports that a heartbeat from the peer, read through this node, acknowledged a send through it.
    public func acknowledged(_ evidence: RelayAcknowledgement, credentialID: Data, nodeID: Data) {
        guard let route = pairs[credentialID]?.routes[nodeID],
              route.evidence.map({ $0.sentAt <= evidence.sentAt }) ?? true else { return }
        route.evidence = evidence
        update()
    }

    /// Drops the pair's two-way evidence, which counts only under the session that produced it.
    func forgetEvidence(credentialID: Data) {
        for route in (pairs[credentialID]?.routes ?? [:]).values { route.evidence = nil }
        update()
    }

    /// The node-list sequence to announce in heartbeats.
    var nodeListSequence: UInt64 { store.discoveryNodes?.sequence ?? 0 }

    /// Asks this node for its lists when a peer's heartbeat announced a higher sequence than ours. It asks once
    /// per sequence. The regular poll covers a node that does not have the list yet.
    func seekList(_ sequence: UInt64, from nodeID: Data) {
        guard sequence > nodeListSequence, let link = links[nodeID], sequence > link.sought else { return }
        link.sought = sequence
        link.socket.askForLists()
    }

    /// Takes an authenticated certificate frame (session type 3): the peer's certificate or its receipt
    /// for ours. If `savePeerCertificate` throws, so does this, and the peer sends the certificate again.
    public func receiveCertificate(_ frame: Data, credentialID: Data) throws {
        guard let pair = pairs[credentialID], frame.prefix(1) == certificateFrame else { return }
        let body = Data(frame.dropFirst())
        if body.count == 32 {
            guard !pair.acknowledged, let resendAt = pair.certificateAt, SHA256.hash(data: certificate) == body else { return }
            pair.acknowledged = true
            pair.certificateAt = resendAt - resendAfter + certificateEvery
            return update()
        }
        guard let verified = try? store.verifyCertificate(body), verified.prefix(32) == pair.peer else { return }
        if expiry(body) > expiry(pair.peerCertificate) {
            try adopt(body, for: pair)
            update()
        }
        pair.send(certificateFrame + SHA256.hash(data: pair.peerCertificate))
    }

    public func close() {
        closed = true
        pending = [:]
        timer?.cancel()
        asking?.cancel()
        store.watchers.withLock { $0[ObjectIdentifier(self)] = nil }
        for dial in dials.values { dial.cancel() }
        for link in links.values { link.socket.close() }
    }

    private static func validity(_ certificate: Data, in store: RelayListStore) -> Int64 {
        (try? store.verifyCertificate(certificate)) == nil ? 0 : expiry(certificate) + coreClockSkew
    }

    private func adopt(_ renewed: Data, for pair: Pair) throws {
        try pair.save(renewed)
        pair.peerCertificate = renewed
        pair.validUntil = Self.validity(renewed, in: store)
        pair.heard = false
        for route in pair.routes.values { route.sendAt = nil }
    }

    /// Whether some node may still accept this end's certificate.
    private var ownUsable: Bool {
        if store.now() > validUntil { return false }
        if !links.isEmpty { return links.values.contains { !$0.refused } }
        return dials.keys.contains { refusals[$0] == nil } || !refusals.values.contains(true)
    }

    private func peerUsable(_ pair: Pair) -> Bool {
        // A node that has not confirmed this end's own certificate may be refusing that one.
        let routes = pair.routes.values.filter { $0.link.notAfter == expiry(certificate) }
        return store.now() <= pair.validUntil && (routes.isEmpty || routes.contains { !$0.refused })
    }

    /// The pairs to ask the core about, those asked longest ago first. E waits only for a peer it has heard.
    private var waiting: [Pair] {
        let start = dialing.now() - .seconds(1 << 40)
        return pairs.values.filter { (!$0.isE || $0.heard) && !peerUsable($0) }
            .sorted { $0.askedAt ?? start < $1.askedAt ?? start }
    }

    /// Asks the core when something waits and the shared timer allows it. Otherwise returns when to look again.
    private func ask(at now: ContinuousClock.Instant) -> ContinuousClock.Instant? {
        guard let core, asking == nil, !revoked, !ownUsable || !waiting.isEmpty else { return nil }
        if let askedAt, now < askedAt + max(askGap, askAfter) { return askedAt + max(askGap, askAfter) }
        askedAt = now
        asking = Task { await fetch(from: core, at: now) }
        return nil
    }

    private func fetch(from core: RelayCoreClient, at now: ContinuousClock.Instant) async {
        var usable = false
        do {
            if !ownUsable {
                let reply = try CoreReply(await core.renewCertificate().send())
                let renewed = try bytes(hexadecimal: reply.certificate)
                _ = try store.verifyCertificate(renewed)
                try renew(renewed)
            }
            let asked = Array(waiting.prefix(pairsPerAsk))
            if !asked.isEmpty {
                for pair in asked { (pair.askedAt, pair.heard) = (now, false) }
                let operation = try core.peerCertificates(credentialIDs: asked.map { $0.record.prefix(32) })
                let returned = try CoreReply(await operation.send()).certificates ?? []
                for (pair, certificate) in zip(asked, returned) where take(certificate, for: pair) { usable = true }
            }
        } catch {
            // Anything else can pass: the core may be unreachable, or the account disabled for a while.
            revoked = error as? RelayError == .rejected("revoked")
        }
        asking = nil
        askGap = usable ? askAfter : min(max(askGap * 2, askAfter), askAtMostAfter)
        update()
        if revoked { onRevoked() }
    }

    /// Adopts a certificate the core returned, if it is usable and matches the pin. The endpoint ID is the hash
    /// of the signing key, so it covers that key too.
    private func take(_ returned: String?, for pair: Pair) -> Bool {
        // A session may have brought a newer one meanwhile, and the nodes may already refuse this one.
        guard !peerUsable(pair), let certificate = try? bytes(hexadecimal: returned),
              Self.validity(certificate, in: store) != 0, certificate.prefix(32) == pair.peer,
              certificate.dropFirst(64).prefix(32) == pair.peerKey,
              expiry(certificate) > expiry(pair.peerCertificate) else { return false }
        return (try? adopt(certificate, for: pair)) != nil
    }

    /// Sends whatever is due, then sleeps until the next resend, dial or window deadline.
    private func update() {
        timer?.cancel()
        guard !closed else { return }
        let now = dialing.now()
        var next: ContinuousClock.Instant?
        func wake(at time: ContinuousClock.Instant?) { next = [next, time].compactMap(\.self).min() }
        func send(_ request: Request, on link: Link, expiring notAfter: Int64, _ message: () -> RouteMessage) {
            if request.sendAt.map({ $0 <= now }) ?? true {
                // Only an unanswered request stalls, so a renewal in the last minute still gets its first try.
                request.stalled = request.sendAt != nil && notAfter - store.now() <= moveBefore
                (request.refused, request.invalid) = (request.sendAt != nil && request.invalid, false)
                request.sendAt = now + resendAfter
                link.send(message())
            }
            wake(at: request.sendAt)
        }

        func recheck(_ validUntil: Int64) {
            let left = validUntil - store.now()
            if left >= 0 { wake(at: now + .seconds(left + 1)) }
        }

        recheck(validUntil)
        for link in links.values {
            if link.notAfter == expiry(certificate) {
                link.confirm()
            } else {
                send(link, on: link, expiring: link.notAfter) {
                    RouteMessage(type: "renew", certificate: hexadecimal(certificate))
                }
            }
        }
        for pair in pairs.values {
            let (e, p) = certificates(pair)
            recheck(pair.validUntil)
            for route in pair.routes.values {
                if store.now() > pair.validUntil {
                    // Without a valid certificate the connection stays open, so that E can hear P on it.
                    route.confirm()
                    (route.e, route.p, route.sendAt) = (0, 0, nil)
                } else if route.e == expiry(e), route.p == expiry(p) {
                    route.confirm()
                } else {
                    send(route, on: route.link, expiring: min(route.e, route.p)) { request(for: pair) }
                }
            }
            wake(at: place(pair, at: now))
            if pair.certificateAt.map({ $0 <= now }) ?? true {
                (pair.certificateAt, pair.acknowledged) = (now + resendAfter, false)
                pair.send(certificateFrame + certificate)
            }
            wake(at: pair.certificateAt)
        }
        let ended = pending.filter { now >= $0.value.endsAt }
        for credentialID in ended.keys { pending[credentialID] = nil }
        defer { for one in ended.values { one.onEnd() } }
        for credentialID in pending.keys { wake(at: wait(for: credentialID, at: now)) }
        wake(at: ask(at: now))
        if store.currentNodes != nil {
            let wanted = Set(pairs.values.flatMap(\.routes.keys) + pending.values.flatMap(\.waits.keys))
            for (id, link) in links where !wanted.contains(id) { link.socket.close() }
        }
        guard let next else { return }
        timer = Task {
            try await dialing.clock.sleep(for: next - dialing.now())
            update()
        }
    }

    private func certificates(_ pair: Pair) -> (e: Data, p: Data) {
        pair.isE ? (certificate, pair.peerCertificate) : (pair.peerCertificate, certificate)
    }

    private func request(for pair: Pair) -> RouteMessage {
        let (e, p) = certificates(pair)
        return RouteMessage(type: "route", record: hexadecimal(pair.record), eCertificate: hexadecimal(e),
                            pCertificate: hexadecimal(p))
    }

    /// What to send right behind `authenticate`: each pair's `route`, and P's first handshake message. Nothing if the
    /// last dial ended on them, since a node that closes with messages unread loses the error that says why.
    private func earlyMessages(on nodeID: Data) -> [URLSessionWebSocketTask.Message] {
        guard !early.contains(nodeID) else { return [] }
        return pairs.values.filter { $0.wanted.contains(nodeID) && store.now() <= $0.validUntil }.flatMap { pair in
            early.insert(nodeID)
            pair.repeatAt[nodeID] = dialing.now() + resendAfter
            return [request(for: pair).text] + (pair.opening().map { [.data($0)] } ?? [])
        }
    }

    /// Dials and routes the pair's open windows. Returns when to look again.
    private func place(_ pair: Pair, at now: ContinuousClock.Instant) -> ContinuousClock.Instant? {
        let active = pair.active.map(\.selectable)
        // Without a current list the routes stay as they are. Adopting one calls `update` again.
        guard let list = store.currentNodes, let selected = try? pair.selection.select(at: now, from: list, routes: active)
        else { return nil }
        let wanted = Set(selected.connect.map(\.id) + selected.retainedRoutes.map(\.nodeID))
        (pair.wanted, pair.routes) = (wanted, pair.routes.filter { wanted.contains($0.key) })
        var next = selected.nextCheckAt
        for node in selected.connect where pair.routes[node.id] == nil {
            if let link = links[node.id] {
                let route = Route(link)
                route.sendAt = pair.repeatAt.removeValue(forKey: node.id)
                pair.routes[node.id] = route
                next = now // Another pass sends the `route`, unless it went out early.
            } else if let at = dial(node, at: now) {
                next = min(next ?? at, at)
            }
        }
        return next
    }

    /// Dials the pending pairing's due windows and sends its due waits and messages. Returns when to look again.
    private func wait(for credentialID: Data, at now: ContinuousClock.Instant) -> ContinuousClock.Instant? {
        guard var waiting = pending[credentialID] else { return nil }
        var next = waiting.endsAt
        if let list = store.currentNodes,
           let order = try? rendezvousOrder(credentialID: credentialID, nodeIDs: list.nodes.map(\.id)) {
            let windows = min(pendingWindows, 1 + Int((now - waiting.startedAt).components.seconds) / pendingWindowEvery)
            if windows < pendingWindows { next = min(next, waiting.startedAt + .seconds(windows * pendingWindowEvery)) }
            let listed = Dictionary(list.nodes.map { ($0.id, $0) }) { first, _ in first }
            // Windows only add, so a wait outside a newer list's order stays until its connection closes.
            for node in order.prefix(windows * windowSize).compactMap({ listed[$0] }) where waiting.waits[node.id] == nil {
                if links[node.id] != nil {
                    waiting.waits[node.id] = Pending.Wait(sendAt: now)
                } else if let at = dial(node, at: now) {
                    next = min(next, at)
                }
            }
        }
        for (nodeID, var wait) in waiting.waits {
            if wait.sendAt <= now {
                wait.sendAt = now + waitAgainAfter
                if let message1 = waiting.message1 { wait.message = (message1, now) }
                links[nodeID]?.send(waiting.ticket.map {
                    RouteMessage(type: "route_pending", pCertificate: hexadecimal(certificate), ticket: hexadecimal($0))
                } ?? RouteMessage(type: "await_pending", credentialID: hexadecimal(credentialID)))
            }
            if let message = wait.message, message.sendAt <= now {
                wait.message?.sendAt = now + resendAfter
                send(message.envelope, on: nodeID)
            }
            waiting.waits[nodeID] = wait
            next = min(next, wait.sendAt, wait.message?.sendAt ?? next)
        }
        pending[credentialID] = waiting
        return next
    }

    /// Dials an unconnected node when it is due. Otherwise returns when it will be.
    private func dial(_ node: RelayNode, at now: ContinuousClock.Instant) -> ContinuousClock.Instant? {
        guard dials[node.id] == nil else { return nil }
        if let at = dialAt[node.id], at > now { return at }
        dials[node.id] = Task { await run(node) }
        return nil
    }

    /// Connects to the node and reads from it until the connection ends.
    private func run(_ node: RelayNode) async {
        let certificate = certificate
        var connection: (socket: RelaySocket, nodeID: Data)?
        var refused = false
        let plain = early.contains(node.id)
        for pair in pairs.values { pair.repeatAt[node.id] = nil }
        dialedAt[node.id] = dialing.now()
        if let url = dialing.nodeURL(node) {
            do {
                connection = try await RelaySocket.connect(to: url, store: store, certificate: certificate, signedBy: signer,
                                                           dialing: dialing) { [weak self] nodeID in
                    nodeID == node.id ? await self?.earlyMessages(on: nodeID) ?? [] : []
                }
            } catch { refused = error as? RelayError == .rejected("certificate_invalid") }
        }
        dials[node.id] = nil
        // A stopped dial says nothing about the node.
        let stopped = connection == nil && Task.isCancelled
        if stopped { early.remove(node.id) }
        if connection == nil, !stopped, certificate == self.certificate { refusals[node.id] = refused }
        if let connection, connection.nodeID == node.id, !closed {
            let link = Link(node, connection.socket, notAfter: expiry(certificate))
            links[node.id] = link
            early.remove(node.id)
            update()
            while let message = try? await link.socket.receiveMessage() { take(message, from: link) }
            (links[node.id], refusals[node.id]) = (nil, nil)
            for pair in pairs.values { pair.routes[node.id] = nil }
            for credentialID in pending.keys { pending[credentialID]?.waits[node.id] = nil }
        }
        connection?.socket.close()
        // A dial that ended on early messages is repeated at once without them.
        let again = connection == nil && !refused && !plain && early.contains(node.id)
        dialAt[node.id] = again ? dialing.now() : nextDial(node.id)
        update()
    }

    /// When to dial a node again after its dial or connection ended.
    private func nextDial(_ id: Data) -> ContinuousClock.Instant {
        if stale.remove(id) != nil, let at = dialedAt[id] { return at + redialAfter }
        return dialing.now() + resendAfter
    }

    private func take(_ message: URLSessionWebSocketTask.Message, from link: Link) {
        if case .data(let envelope) = message {
            onEnvelope(link.id, envelope)
            guard envelope.count >= 72, let kind = RelayKind(rawValue: envelope[64]) else { return }
            // A session would answer a copy of a pairing message 1.
            for one in pending.values where one.receive(link.id, kind, envelope) { return }
            for pair in pairs.values {
                if let payload = try? RelayEnvelope.open(envelope, from: pair.peer, to: certificate.prefix(32), kind: kind) {
                    if pair.isE, !pair.heard, pair.routes[link.id]?.e ?? 0 == 0, !peerUsable(pair) {
                        pair.heard = true
                        update()
                    }
                    pair.receive(link.id, kind, payload)
                }
            }
            return
        }
        // An unconfirmed request is sent again, so anything else can be ignored.
        guard case .string(let text) = message,
              let reply = try? JSONDecoder().decode(RouteMessage.self, from: Data(text.utf8)) else { return }
        if reply.type == "pending" {
            return match(reply, on: link.id)
        } else if reply.type == "error", reply.code == "certificate_invalid" {
            link.invalid = true
            for pair in pairs.values { pair.routes[link.id]?.invalid = true }
            return
        } else if reply.type == "renewed", let notAfter = reply.notAfter {
            link.notAfter = notAfter
        } else if reply.type == "routed", let e = reply.eNotAfter, let p = reply.pNotAfter,
                  let credentialID = try? bytes(hexadecimal: reply.credentialID, count: 32),
                  let pair = pairs[credentialID], let route = pair.routes[link.id] {
            let added = route.e == 0
            (route.e, route.p) = (e, p)
            if added { pair.routed(link.id) }
        } else {
            return
        }
        update()
    }

    /// Reports a match once it verifies. The node is untrusted, and another one can still match.
    private func match(_ message: RouteMessage, on nodeID: Data) {
        guard let ticket = try? bytes(hexadecimal: message.ticket), let body = try? store.verifyTicket(ticket),
              let redeemer = try? bytes(hexadecimal: message.pCertificate),
              let peer = try? store.verifyCertificate(redeemer).prefix(32),
              body.dropFirst(32).prefix(32) == certificate.prefix(32), body.dropFirst(64).prefix(32) == peer,
              let waiting = pending[body.prefix(32)], waiting.waits[nodeID] != nil else { return }
        // The ticket exists by now, so it has expired by then.
        pending[body.prefix(32)]?.endsAt = min(waiting.endsAt, dialing.now() + ticketLifetime)
        update()
        waiting.onMatch(RelayPendingMatch(nodeID: nodeID, ticket: ticket, certificate: redeemer))
    }
}
