import Foundation

private typealias Instant = ContinuousClock.Instant

private let every = Duration.seconds(5)
private let freshKeyAfter = Duration.seconds(20)
private let unconfirmedFor = Duration.seconds(10)
private let unroutedFor = Duration.seconds(60)
private let silentFor = Duration.seconds(20)
private let keepOldFor = Duration.seconds(10)
private let recent = Duration.seconds(15)
// Every third heartbeat, since a path's delay changes slowly.
private let echoAfter = every * 2.5
// A node that has missed a heartbeat gets no new data.
private let quietAfter = every * 1.5
// The lowest of these hides delay from a passing queue.
private let keptTrips = 3
private let maxFrames = 1_024
private let maxCandidatesPerNode = 2

private final class Message {
    var started = false
    let done: @Sendable (Result<Void, any Error>) -> Void

    init(_ done: @escaping @Sendable (Result<Void, any Error>) -> Void) { self.done = done }
}

private struct Outgoing {
    let message: Message, last: Bool, body: Data
    /// When it was last sent, and through which node if only one.
    var sentAt: Instant?, nodeID: Data?
}

/// E's answer to a message 1, for later copies of it, and the node that brought the first one.
private struct Reply {
    let ephemeral: Data, nodeID: Data, message2: Data, expires: Instant
}

/// P's unanswered handshake.
private struct Attempt {
    let at: Instant, handshake: RelayHandshake, message1: Data
}

/// Data in both directions. It continues into a replacement session unless the ends settle on a new generation.
private struct Stream {
    let generation: UInt64
    /// Frames in stream order. The first has sequence `acknowledged`.
    var unacknowledged: [Outgoing] = [], acknowledged: UInt64 = 0
    /// Frames received ahead of sequence `delivered`, the next to deliver.
    var buffered: [UInt64: Data] = [:], delivered: UInt64 = 0
}

/// One set of session keys.
private final class LiveSession {
    let transport: RelaySession, reply: Reply?
    var sent: [UInt64: (nodeID: Data, at: Instant)] = [:], received: [Data: [(counter: UInt64, at: Instant)]] = [:]
    var echoedAt: [Data: Instant] = [:]
    /// Our stream generation when the session started. Every heartbeat on it repeats this.
    var offered = none
    /// The peer's offer arrived, so both ends agree on the stream. No data moves before that.
    var decided = false
    var heard: Data?, heardAt: Instant

    init(_ transport: RelaySession, reply: Reply? = nil, at now: Instant) {
        (self.transport, self.reply, heardAt) = (transport, reply, now)
    }
}

/// One notice from E to P, in the form each way of sending it needs.
public struct RelayNotice: Sendable {
    let message: Data, sealed: Data, storeTTL: UInt32, wake: Bool

    /// `message` is what `send` gives an online peer. `sealed` is the same notice for the core: 29 to 2,800
    /// bytes, encrypted with the pair's notification key as in v0. The core keeps it `storeTTL` seconds for the
    /// peer to take, or not at all for zero. `wake` wakes the peer through APNs.
    public init(message: Data, sealed: Data, storeTTL: UInt32, wake: Bool) {
        (self.message, self.sealed, self.storeTTL, self.wake) = (message, sealed, storeTTL, wake)
    }
}

/// One prepared notice. Call `send` again after `RelayError.coreUnreachable`.
public final class RelayNoticeOperation {
    private let session: RelayPairSession, message: Data, push: RelayCoreOperation
    private var delivery: Task<Bool, Never>?

    fileprivate init(_ session: RelayPairSession, _ message: Data, _ push: RelayCoreOperation) {
        (self.session, self.message, self.push) = (session, message, push)
    }

    /// Returns nil once an online peer has the notice as session data. Otherwise the core gets one push and its
    /// response is returned. If the peer vanishes or the stream ends before the peer acknowledged the session
    /// data, the core gets the push too, so the peer may get both.
    public nonisolated(nonsending) func send() async throws -> (status: Int, body: Data)? {
        let delivery = delivery ?? Task { [session, message] in await session.deliver(message) }
        self.delivery = delivery
        return await delivery.value ? nil : try await push.send()
    }
}

/// Runs one active pair's encrypted session over every node that routes it. P starts the handshake and
/// E answers. Keep a reference for as long as the pair should stay connected.
public actor RelayPairSession {
    private typealias Target = (nodeID: Data, twoWay: Bool, send: @Sendable (_ envelope: Data) -> Void)

    /// The session and its routes call each other while they handle one envelope, so they share an executor.
    public nonisolated var unownedExecutor: UnownedSerialExecutor { routes.unownedExecutor }

    private let routes: RelayRoutes, dialing: RelayDialing
    private let pair: RelayPair, isP: Bool
    private let secret: Data, pin: Data, pairSecret: Data
    private let onData: @Sendable (_ chunk: Data) -> Void
    private let onRestart: (@Sendable () -> Void)?
    private var stream = Stream(generation: none)
    /// The session we send on.
    private var live: LiveSession?
    /// The session that `live` replaced at E, for receiving only. P discards its own before it starts another.
    private var old: (session: LiveSession, until: Instant)?
    /// E's answered sessions, until a frame from P proves that P holds the keys of one.
    private var candidates: [LiveSession] = []
    private var attempt: Attempt?
    private var queue: [Outgoing] = []
    /// The last round trips to the peer through each node.
    private var trips: [Data: [Duration]] = [:]
    /// The node that carries our data.
    private var fastest: Data?
    /// When the next heartbeat or message 1 is due. Nil means now.
    private var beatAt: Instant?, unroutedAt: Instant?
    private var timer: Task<Void, any Error>?
    private var closed = false

    /// Adds the pair of this 224-byte active record to `routes`. `secret` is this endpoint's static X25519 key
    /// and `pin` the peer's public one. `savePeerCertificate` stores the peer's renewed certificate. `onData`
    /// takes the peer's chunks in order, and each is acknowledged once it returns. Both calls hold up the
    /// routes, so return quickly. `onRestart` runs when the stream starts over because an end restarted or
    /// the ends settled on a new generation: data before it may be partly delivered, so an application
    /// protocol that frames messages across chunks must reset its parser and state.
    public init(routes: RelayRoutes, record: Data, peerCertificate: Data,
                savePeerCertificate: @escaping @Sendable (Data) throws -> Void, secret: Data, pinnedTo pin: Data,
                pairSecret: Data, onData: @escaping @Sendable (_ chunk: Data) -> Void,
                onRestart: (@Sendable () -> Void)? = nil) async throws {
        guard record.count == 224, [secret, pin, pairSecret].allSatisfy({ $0.count == 32 }) else {
            throw RelayError.invalidMessage
        }
        let ids = [0, 32, 64].map { Data(record.dropFirst($0).prefix(32)) }
        pair = try RelayPair(credential: ids[0], e: ids[1], p: ids[2])
        isP = peerCertificate.prefix(32) == ids[1]
        (self.routes, self.onData, self.onRestart) = (routes, onData, onRestart)
        (self.secret, self.pin, self.pairSecret) = (secret, pin, pairSecret)
        dialing = routes.dialing
        try await routes.addPair(
            record: record, peerCertificate: peerCertificate, peerKey: pin, savePeerCertificate: savePeerCertificate,
            send: { [weak self] frame in self?.assumeIsolated { $0.send(frame: frame) } },
            routed: { [weak self] nodeID in self?.assumeIsolated { $0.routed(nodeID) } },
            receive: { [weak self] nodeID, kind, payload in self?.assumeIsolated { $0.receive(payload, kind, from: nodeID) } },
            opening: { [weak self] in self?.assumeIsolated { $0.opening() } })
        update()
    }

    deinit { timer?.cancel() }

    /// Sends a message, split into chunks of at most 65,502 bytes. Returns once the peer's application has all
    /// of it. Throws `RelayError.deliveryUnknown` when the stream ends first, because the peer may or may not
    /// have received it. Cancelling the calling task does not withdraw the message.
    public func send(_ message: Data) async throws {
        try await withCheckedThrowingContinuation { continuation in
            enqueue(message) { continuation.resume(with: $0) }
        }
    }

    /// Queues a message behind those already queued and returns at once. `done` gets what `send(_:)` would
    /// return or throw. Use it to send several messages in order without waiting for each acknowledgement,
    /// which comes with the peer's next heartbeat.
    public func submit(_ message: Data, done: @escaping @Sendable (Result<Void, any Error>) -> Void = { _ in }) {
        enqueue(message, done: done)
    }

    func enqueue(_ message: Data, done: @escaping @Sendable (Result<Void, any Error>) -> Void) {
        guard !closed else { return done(.failure(RelayError.closed)) }
        let bodies = chunks(message), message = Message(done)
        for (index, body) in bodies.enumerated() {
            queue.append(Outgoing(message: message, last: index == bodies.count - 1, body: body))
        }
        update()
    }

    /// Prepares E's notice to P. `core` is E's client.
    public nonisolated func notify(_ notice: RelayNotice, through core: RelayCoreClient) -> RelayNoticeOperation {
        let ttl = withUnsafeBytes(of: notice.storeTTL.bigEndian) { Data($0) }
        let push = core.push(pair.p + pair.credential + ttl + Data([notice.wake ? 1 : 0]) + notice.sealed)
        return RelayNoticeOperation(self, notice.message, push)
    }

    /// Sends to an online peer. False means it was offline, or never acknowledged and may lack the message.
    fileprivate func deliver(_ message: Data) async -> Bool {
        guard isOnline else { return false }
        let (outcomes, finish) = AsyncStream<Bool>.makeStream()
        enqueue(message) { finish.yield((try? $0.get()) != nil) }
        let watch = Task {
            // A replaced session has no two-way node until its first heartbeats return, so give the peer time first.
            var wait = recent
            repeat {
                try await dialing.clock.sleep(for: wait)
                wait = every
            } while isOnline
            finish.yield(false)
        }
        defer { watch.cancel() }
        return await outcomes.first { _ in true } ?? false
    }

    private var isOnline: Bool { live != nil && targets.contains(where: \.twoWay) }

    /// Tells the peer and erases the session keys. Call it on revocation and before closing the routes.
    public func close() {
        transmit(closeFrame, to: targets)
        closed = true
        timer?.cancel()
        attempt = nil
        for session in candidates + [live, old?.session].compactMap(\.self) { drop(session) }
        restart(none)
        for frame in queue where frame.last { frame.message.done(.failure(RelayError.closed)) }
        queue = []
    }

    /// Discards a session's keys. The stream waits for the next session.
    private func drop(_ session: LiveSession) {
        session.transport.close()
        candidates.removeAll { $0 === session }
        if session === old?.session { old = nil }
        if session === live { (live, beatAt) = (nil, nil) }
    }

    private func start(_ session: LiveSession) {
        if let old { drop(old.session) }
        old = live.map { ($0, dialing.now() + keepOldFor) }
        (live, beatAt) = (session, nil)
        session.offered = stream.generation
        routes.assumeIsolated { $0.forgetEvidence(credentialID: pair.credential) }
    }

    /// Settles the stream from the two offers alone, so both ends decide alike.
    private func decide(_ live: LiveSession, _ offered: UInt64) {
        live.decided = true
        let generation = decideGeneration(live.offered, offered)
        if generation == live.offered {
            for index in stream.unacknowledged.indices { stream.unacknowledged[index].sentAt = nil }
        } else {
            if let old { drop(old.session) }
            restart(generation)
        }
    }

    /// Starts an empty stream. Whatever was sent on the last one has an unknown fate. Replacing a stream also drops
    /// what still waits: it was written for the old one, and the application is about to start over.
    private func restart(_ generation: UInt64) {
        // A message's last frame settles it, whether that frame was sent or still waits here.
        // The first generation replaces nothing, and `close` fails what waits itself.
        let replaced = stream.generation != none && generation != none
        for frame in stream.unacknowledged + queue where frame.last && (replaced || frame.message.started) {
            frame.message.done(.failure(RelayError.deliveryUnknown))
        }
        queue.removeAll { replaced || $0.message.started }
        stream = Stream(generation: generation)
        onRestart?()
    }

    /// Sends whatever is due, then sleeps until the next heartbeat, handshake message or resend.
    private func update() {
        timer?.cancel()
        guard !closed else { return }
        let now = dialing.now()
        if let old, old.until <= now { drop(old.session) }
        // E may have dropped these keys unconfirmed, or restarted. Only P can start over.
        if isP, let live, live.heardAt + silentFor <= now { drop(live) }
        if beatAt.map({ $0 <= now }) ?? true {
            beatAt = now + every
            beat(at: now)
        }
        var next = beatAt ?? now
        if let old { next = min(next, old.until) }
        if isP, let live { next = min(next, live.heardAt + silentFor) }
        if let live, live.decided {
            let room = min(queue.count, maxFrames - stream.unacknowledged.count)
            for frame in queue.prefix(room) { frame.message.started = true }
            stream.unacknowledged += queue.prefix(room)
            queue.removeFirst(room)
            for index in stream.unacknowledged.indices {
                let frame = stream.unacknowledged[index]
                if frame.sentAt.map({ $0 + every <= now }) ?? true {
                    let chosen = chosenTargets(for: live, resending: frame.sentAt == nil ? nil : frame)
                    stream.unacknowledged[index].sentAt = now
                    stream.unacknowledged[index].nodeID = chosen.count == 1 ? chosen[0].nodeID : nil
                    transmit(dataFrame(stream.acknowledged + UInt64(index), frame.body), to: chosen)
                    if self.live !== live { break }
                }
                next = min(next, (stream.unacknowledged[index].sentAt ?? now) + every)
            }
        }
        // A session that ended above is replaced at once.
        let wake = min(next, beatAt ?? now)
        timer = Task { [weak self, dialing] in
            try await dialing.clock.sleep(for: max(.zero, wake - dialing.now()))
            await self?.update()
        }
    }

    private func beat(at now: Instant) {
        let targets = targets
        guard !targets.isEmpty else {
            unroutedAt = unroutedAt ?? now
            if let unroutedAt, now - unroutedAt >= unroutedFor, let live { drop(live) }
            return
        }
        unroutedAt = nil
        if let live {
            live.sent = live.sent.filter { now - $0.value.at <= recent }
            for target in targets { heartbeat(through: target) }
        } else if isP {
            refreshAttempt(at: now)
            for target in targets { offer(through: target) }
        }
    }

    private func refreshAttempt(at now: Instant) {
        if attempt.map({ now - $0.at >= freshKeyAfter }) ?? true { attempt = begin(at: now) }
    }

    /// Message 1 for a node that has yet to confirm the pair's route. It goes out again once the node does.
    private func opening() -> Data? {
        guard isP, live == nil, !closed else { return nil }
        refreshAttempt(at: dialing.now())
        return attempt.flatMap { try? RelayEnvelope.encode($0.message1, from: pair.p, to: pair.e, kind: .handshake) }
    }

    private func begin(at now: Instant) -> Attempt? {
        guard let handshake = try? RelayHandshake(pair: pair, secret: secret, role: .initiator(pin), pairSecret: pairSecret),
              let message1 = try? handshake.write() else { return nil }
        return Attempt(at: now, handshake: handshake, message1: message1)
    }

    private func offer(through target: Target) {
        if let attempt { envelope(attempt.message1, .handshake, through: target) }
    }

    /// A node newly routes the pair.
    private func routed(_ nodeID: Data) {
        if let target = target(nodeID), live != nil || attempt != nil {
            if live != nil { heartbeat(through: target) } else { offer(through: target) }
        } else {
            beatAt = nil
        }
        update()
    }

    private func receive(_ payload: Data, _ kind: RelayKind, from nodeID: Data) {
        guard !closed else { return }
        let now = dialing.now()
        for candidate in candidates where candidate.reply!.expires <= now { drop(candidate) }
        switch kind {
        case .data: open(payload, from: nodeID)
        case .handshake where isP: finish(payload, from: nodeID)
        case .handshake: answer(payload, from: nodeID)
        case .close: break
        }
    }

    private func finish(_ message2: Data, from nodeID: Data) {
        guard let handshake = attempt?.handshake else { return }
        let first = status(nodeID, counter: none, offered: stream.generation)
        // A stale or forged reply changes nothing. The genuine one can still complete this attempt.
        guard (try? handshake.read(message2)) != nil,
              let (transport, heartbeat) = try? handshake.startSession(pinnedTo: pin, heartbeat: first.frame)
        else { return }
        attempt = nil
        let now = dialing.now(), session = LiveSession(transport, at: now)
        session.sent[0] = (nodeID, now)
        // Before `start`, which lets the routes send a certificate on the new session.
        if let target = target(nodeID) { envelope(heartbeat, .data, through: target) }
        start(session)
        update()
    }

    /// Answers the first copy of a message 1, and later copies with the same reply.
    private func answer(_ message1: Data, from nodeID: Data) {
        let now = dialing.now(), ephemeral = message1.prefix(32)
        var session = (candidates + [live].compactMap(\.self)).first { $0.reply?.ephemeral == ephemeral }
        if session == nil {
            // A node that replays old handshakes fills only its own places and displaces nothing.
            guard candidates.count(where: { $0.reply?.nodeID == nodeID }) < maxCandidatesPerNode else { return }
            guard let handshake = try? RelayHandshake(pair: pair, secret: secret, role: .responder, pairSecret: pairSecret),
                  (try? handshake.read(message1)) != nil, let message2 = try? handshake.write(),
                  let transport = try? handshake.session(pinnedTo: pin) else { return }
            let reply = Reply(ephemeral: ephemeral, nodeID: nodeID, message2: message2, expires: now + unconfirmedFor)
            let answered = LiveSession(transport, reply: reply, at: now)
            candidates.append(answered)
            session = answered
        }
        guard let session, let reply = session.reply, let target = target(nodeID) else { return }
        envelope(reply.message2, .handshake, through: target)
        // P sends no data before it has our offer, so that goes along, once per node. The generation can change only
        // when a session starts, which drops the other candidates, or while the live one is undecided.
        guard session !== live, live?.decided ?? true, !session.sent.values.contains(where: { $0.nodeID == nodeID })
        else { return }
        // Sealing fails once P took too long to confirm these keys.
        guard let offer = try? session.transport.seal(status(nodeID, counter: none, offered: stream.generation).frame).first
        else { return drop(session) }
        session.sent[uint64(offer, at: 0)] = (nodeID, now)
        envelope(offer, .data, through: target)
    }

    private func open(_ payload: Data, from nodeID: Data) {
        for session in candidates + [live, old?.session].compactMap(\.self) {
            do {
                guard let frame = try session.transport.openV1(payload) else { continue }
                if candidates.contains(where: { $0 === session }) {
                    candidates.removeAll { $0 === session }
                    for other in candidates { drop(other) }
                    start(session)
                }
                take(frame, uint64(payload, at: 0), from: nodeID, in: session)
                break
            } catch { // These keys reached their age or message limit.
                drop(session)
            }
        }
        update()
    }

    private func take(_ frame: Data, _ counter: UInt64, from nodeID: Data, in session: LiveSession) {
        let now = dialing.now()
        (session.heard, session.heardAt) = (nodeID, now)
        // Only a counter with no later, higher one can still become the highest recent counter.
        session.received[nodeID] = (session.received[nodeID] ?? []).filter { $0.counter > counter && now - $0.at <= recent }
            + [(counter, now)]
        if frame.first == 3 {
            // If saving fails, the peer sends its certificate again.
            routes.assumeIsolated { try? $0.receiveCertificate(frame, credentialID: pair.credential) }
        } else if frame.first == 1, frame.count >= 9, session.decided {
            let sequence = uint64(frame, at: 1)
            if sequence >= stream.delivered, sequence - stream.delivered < maxFrames, stream.buffered[sequence] == nil {
                stream.buffered[sequence] = Data(frame.dropFirst(9))
            }
            while let body = stream.buffered.removeValue(forKey: stream.delivered) {
                onData(body)
                stream.delivered += 1
            }
        } else if let beat = Heartbeat(frame) {
            if session === live, !session.decided { decide(session, beat.offered) }
            if beat.current == stream.generation, beat.delivered != none, beat.delivered >= stream.acknowledged {
                let count = Int(min(beat.delivered - stream.acknowledged, UInt64(maxFrames))) + 1
                let done = stream.unacknowledged.prefix(count)
                stream.unacknowledged.removeFirst(done.count)
                stream.acknowledged += UInt64(done.count)
                for frame in done where frame.last { frame.message.done(.success(())) }
            }
            if beat.nodeID == nodeID { _ = acknowledged(beat.counter, from: nodeID, in: session, at: now) }
            routes.assumeIsolated { $0.seekList(beat.nodeListSequence, from: nodeID) }
            if session === live, session.echoedAt[nodeID].map({ now - $0 >= echoAfter }) ?? true, let target = target(nodeID) {
                session.echoedAt[nodeID] = now
                transmit(echoFrame(counter), to: [target])
            }
        } else if frame.first == 5, frame.count == 9 {
            if let sentAt = acknowledged(uint64(frame, at: 1), from: nodeID, in: session, at: now) {
                trips[nodeID] = (trips[nodeID] ?? []).suffix(keptTrips - 1) + [now - sentAt]
            }
        } else if frame == closeFrame {
            drop(session)
        }
    }

    private var targets: [Target] { routes.assumeIsolated { $0.routes(for: pair.credential) } }
    private var nodeListSequence: UInt64 { routes.assumeIsolated { $0.nodeListSequence } }

    private func target(_ nodeID: Data) -> Target? { targets.first { $0.nodeID == nodeID } }

    /// Records that the peer received this counter through the node it was sent through. Returns when it was sent.
    private func acknowledged(_ counter: UInt64, from nodeID: Data, in session: LiveSession, at now: Instant) -> Instant? {
        guard session === live, let sent = session.sent[counter], sent.nodeID == nodeID else { return nil }
        routes.assumeIsolated {
            $0.acknowledged(RelayAcknowledgement(sentAt: sent.at, receivedAt: now), credentialID: pair.credential,
                            nodeID: nodeID)
        }
        return sent.at
    }

    /// Where to send a frame: the node with the shortest round trip, or for a resend another two-way node.
    /// Both ends time the same path, so they choose alike. Until a peer answers with echoes, the node it was last
    /// heard on, or every node.
    private func chosenTargets(for live: LiveSession, resending frame: Outgoing? = nil) -> [Target] {
        let now = dialing.now(), targets = targets
        let timed = targets.compactMap { target -> (target: Target, trip: Duration)? in
            guard target.twoWay, let heardAt = live.received[target.nodeID]?.last?.at, now - heardAt < quietAfter,
                  let trip = trips[target.nodeID]?.min() else { return nil }
            return (target, trip)
        }.sorted { $0.trip < $1.trip }
        if let frame, let another = (timed.map(\.target) + targets).first(where: { $0.twoWay && $0.nodeID != frame.nodeID }) {
            return [another]
        }
        guard let best = timed.first else { return targets.first { $0.nodeID == live.heard }.map { [$0] } ?? targets }
        // Only a clear difference moves the pair, so nodes that are about as fast do not take turns.
        let limit = max(best.trip + .milliseconds(20), best.trip * 1.25)
        let chosen = timed.first { $0.target.nodeID == fastest && $0.trip <= limit } ?? best
        fastest = chosen.target.nodeID
        return [chosen.target]
    }

    /// Sends a certificate frame for the routes, which repeat one dropped here. A session starts with a heartbeat.
    private func send(frame: Data) {
        if let live, !live.sent.isEmpty { transmit(frame, to: chosenTargets(for: live)) }
    }

    private func heartbeat(through target: Target) {
        guard let live else { return }
        let now = dialing.now()
        let heard = live.received[target.nodeID]?.first { now - $0.at <= recent }
        transmit(status(target.nodeID, counter: heard?.counter ?? none, offered: live.offered).frame, to: [target])
    }

    private func status(_ nodeID: Data, counter: UInt64, offered: UInt64) -> Heartbeat {
        Heartbeat(nodeID: nodeID, counter: counter, delivered: stream.delivered &- 1, nodeListSequence: nodeListSequence,
                  offered: offered, current: stream.generation)
    }

    /// Seals the frame under its own counter for each node.
    private func transmit(_ frame: Data, to targets: [Target]) {
        for target in targets {
            guard let live else { return }
            // Sealing fails once these keys reach their age or message limit.
            guard let sealed = try? live.transport.seal(frame).first else { return drop(live) }
            live.sent[uint64(sealed, at: 0)] = (target.nodeID, dialing.now())
            envelope(sealed, .data, through: target)
        }
    }

    private func envelope(_ payload: Data, _ kind: RelayKind, through target: Target) {
        let (from, to) = isP ? (pair.p, pair.e) : (pair.e, pair.p)
        if let envelope = try? RelayEnvelope.encode(payload, from: from, to: to, kind: kind) { target.send(envelope) }
    }
}
