import CryptoKit
import Foundation

private let candidatesPerNode = 2
private let recordSize = 224

/// What each end stores for a new pair.
public struct RelayNewPair: Sendable {
    /// The 224-byte active pair record.
    public let record: Data
    public let peerCertificate: Data
    /// The peer's X25519 key to pin for sessions.
    public let peerKey: Data
    public let pairSecret: Data
}

/// Pairs with whoever redeems a credential. The routes keep it until it ends, so hold it only to `close()` it.
public actor RelayInviter {
    private struct Peer {
        let id: Data, key: Data, certificate: Data, pair: RelayPair, signature: Data
    }

    /// The exchange whose message 3 authenticated.
    private struct Winner {
        let message1: Data, message2: Data, message3: Data, pairSecret: Data
        /// Nil until the application has stored the pair, since it tells the peer that it is paired.
        var message4: Data?
    }

    /// The pairing and its routes call each other while they handle one envelope, so they share an executor.
    public nonisolated var unownedExecutor: UnownedSerialExecutor { routes.unownedExecutor }

    private let routes: RelayRoutes, credentialID: Data, own: Data, secret: Data
    private let onPaired: @Sendable (RelayNewPair) async throws -> Void, onFailed: @Sendable (any Error) -> Void
    private var psk: Data, peer: Peer?, winner: Winner?
    /// Unproven exchanges by message 1, and those each node holds a place for, oldest first. Any node can
    /// deliver a message 1, so each has its own places.
    private var candidates: [Data: PairingHandshake] = [:], places: [Data: [Data]] = [:]

    /// Call this as soon as the core issues the credential, before showing it. `psk` is the QR's `p` and `secret`
    /// this endpoint's static X25519 key. In `onPaired`, store the pair durably and start its `RelayPairSession`.
    /// The peer learns that it is paired once that returns. `onFailed` means a new credential is needed:
    /// `RelayCoreError.expired`, or the error `onPaired` threw.
    public init(routes: RelayRoutes, credentialID: Data, psk: Data, secret: Data,
                onPaired: @escaping @Sendable (RelayNewPair) async throws -> Void,
                onFailed: @escaping @Sendable (any Error) -> Void) async throws {
        guard [credentialID, psk, secret].allSatisfy({ $0.count == 32 }) else { throw RelayError.invalidMessage }
        (self.routes, self.credentialID, self.psk, self.secret) = (routes, credentialID, psk, secret)
        (self.onPaired, self.onFailed) = (onPaired, onFailed)
        own = await routes.certificate.prefix(32)
        await routes.awaitPending(
            credentialID: credentialID,
            onMatch: { match in self.assumeIsolated { $0.matched(match) } },
            receive: { nodeID, kind, envelope in
                self.assumeIsolated { $0.receive(envelope, kind, from: nodeID) }
            },
            onEnd: { self.assumeIsolated { $0.expired() } })
    }

    /// Abandons the pairing. After `onPaired` it ends by itself, at the peer's first session handshake.
    public func close() {
        routes.assumeIsolated { $0.endPending(credentialID: credentialID) }
        release()
    }

    private func release() { (candidates, places, psk) = ([:], [:], Data()) }

    private func expired() {
        release()
        if winner == nil { onFailed(RelayCoreError.expired) }
    }

    /// The node has both ends and starts over at message 1.
    private func matched(_ match: RelayPendingMatch) {
        if peer == nil {
            let id = Data(match.certificate.prefix(32))
            guard let pair = try? RelayPair(credential: credentialID, e: own, p: id) else { return }
            peer = Peer(id: id, key: Data(match.certificate.dropFirst(64).prefix(32)), certificate: match.certificate,
                        pair: pair, signature: Data(match.ticket.dropFirst(96).prefix(64)))
        }
        repeating(winner?.message4, on: match.nodeID)
    }

    /// Returns whether the envelope was part of this pairing.
    private func receive(_ envelope: Data, _ kind: RelayKind, from nodeID: Data) -> Bool {
        guard let peer, let payload = try? RelayEnvelope.open(envelope, from: peer.id, to: own, kind: kind) else { return false }
        switch (kind, payload.count) {
        case (.handshake, 96):
            guard let winner else { return answer(payload, peer, from: nodeID) }
            if payload == winner.message1 {
                routes.assumeIsolated { $0.send(winner.message2, on: nodeID) }
                return true
            }
            // P makes one message 1 per ticket, and only P can make another: its first session handshake.
            if (try? PairingHandshake(answering: payload, from: peer.key, pair: peer.pair, secret: secret,
                                      psk: winner.pairSecret)) != nil { close() }
            return false
        case (.data, 176):
            guard let winner else { return confirm(payload, peer) }
            guard payload == winner.message3 else { return false }
            repeating(winner.message4, on: nodeID)
            return true
        default: return false
        }
    }

    private func answer(_ message1: Data, _ peer: Peer, from nodeID: Data) -> Bool {
        guard let candidate = candidates[message1] ?? (try? PairingHandshake(
            answering: message1, from: peer.key, pair: peer.pair, secret: secret, psk: psk)) else { return false }
        candidates[message1] = candidate
        var held = places[nodeID] ?? []
        if !held.contains(message1) { held.append(message1) }
        let oldest = held.count > candidatesPerNode ? held.removeFirst() : nil
        places[nodeID] = held
        if let oldest, !places.values.contains(where: { $0.contains(oldest) }) { candidates[oldest] = nil }
        repeating(try? RelayEnvelope.encode(candidate.message, from: own, to: peer.id, kind: .handshake), on: nodeID)
        return true
    }

    private func confirm(_ message3: Data, _ peer: Peer) -> Bool {
        let (signer, certificate) = routes.assumeIsolated { ($0.signer, $0.certificate) }
        for (message1, candidate) in candidates {
            guard let result = candidate.confirm(message3, pending: peer.signature, signedBy: signer, certificate: certificate),
                  let message2 = try? RelayEnvelope.encode(candidate.message, from: own, to: peer.id, kind: .handshake),
                  let message4 = try? RelayEnvelope.encode(result.message4, from: own, to: peer.id, kind: .data)
            else { continue }
            winner = Winner(message1: message1, message2: message2, message3: message3, pairSecret: result.pairSecret)
            release()
            repeating(nil)
            let pair = RelayNewPair(record: result.record, peerCertificate: peer.certificate, peerKey: peer.key,
                                    pairSecret: result.pairSecret)
            Task {
                do {
                    try await onPaired(pair)
                    winner?.message4 = message4
                    repeating(message4)
                } catch {
                    close()
                    onFailed(error)
                }
            }
            return true
        }
        return false
    }

    private func repeating(_ envelope: Data?, on nodeID: Data? = nil) {
        routes.assumeIsolated { $0.keepSending(envelope, credentialID: credentialID, nodeID: nodeID) }
    }
}

/// Pairs with the inviter named in a QR, after redeeming its credential. The routes keep it until it ends, so
/// hold it only to `close()` it.
public actor RelayJoiner {
    /// The pairing and its routes call each other while they handle one envelope, so they share an executor.
    public nonisolated var unownedExecutor: UnownedSerialExecutor { routes.unownedExecutor }

    private let routes: RelayRoutes, pair: RelayPair, ticket: Data, inviterSigningKey: Data, inviterKey: Data
    private let onPaired: @Sendable (RelayNewPair) async throws -> Void, onFailed: @Sendable (any Error) -> Void
    private var handshake: PairingHandshake?
    /// The message 2 this end read, and its stored answer.
    private var answered: (message2: Data, message3: Data, pairSecret: Data)?

    /// Pass the ticket from the redemption, and its operation's `firstSentAt`, as soon as it returns. The
    /// inviter's keys and `psk`, its `p`, come from the QR. `secret` is this endpoint's static X25519 key. In
    /// `onPaired`, store the pair durably and start its `RelayPairSession`. `onFailed` means a new credential is
    /// needed: `RelayCoreError.expired`, `RelayError.confirmationFailed`, or the error `onPaired` threw.
    public init(routes: RelayRoutes, ticket: Data, firstSentAt: ContinuousClock.Instant, inviterSigningKey: Data,
                inviterKey: Data, psk: Data, secret: Data,
                onPaired: @escaping @Sendable (RelayNewPair) async throws -> Void,
                onFailed: @escaping @Sendable (any Error) -> Void) async throws {
        let body = try routes.store.verifyTicket(ticket), ids = [0, 32, 64].map { Data(body.dropFirst($0).prefix(32)) }
        guard SHA256.hash(data: inviterSigningKey) == ids[1] else { throw RelayCoreError.identity }
        let pair = try RelayPair(credential: ids[0], e: ids[1], p: ids[2])
        let handshake = try PairingHandshake(pair: pair, secret: secret, psk: psk, inviterKey: inviterKey)
        let message1 = try RelayEnvelope.encode(handshake.message, from: pair.p, to: pair.e, kind: .handshake)
        (self.routes, self.pair, self.ticket, self.handshake) = (routes, pair, body, handshake)
        (self.inviterSigningKey, self.inviterKey) = (inviterSigningKey, inviterKey)
        (self.onPaired, self.onFailed) = (onPaired, onFailed)
        try await routes.routePending(
            ticket: ticket, firstSentAt: firstSentAt, message1: message1,
            receive: { nodeID, kind, envelope in
                self.assumeIsolated { $0.receive(envelope, kind, from: nodeID) }
            },
            onEnd: { self.assumeIsolated { $0.expired() } })
    }

    /// Abandons the pairing.
    public func close() {
        (handshake, answered) = (nil, nil)
        routes.assumeIsolated { $0.endPending(credentialID: pair.credential) }
    }

    private func expired() {
        guard handshake != nil else { return }
        (handshake, answered) = (nil, nil)
        onFailed(RelayCoreError.expired)
    }

    /// Returns whether the envelope was part of this pairing.
    private func receive(_ envelope: Data, _ kind: RelayKind, from nodeID: Data) -> Bool {
        guard let handshake, let payload = try? RelayEnvelope.open(envelope, from: pair.e, to: pair.p, kind: kind)
        else { return false }
        if kind == .handshake {
            let signer = routes.assumeIsolated { $0.signer }
            if answered == nil, let reply = handshake.finish(payload, signedBy: signer),
               let message3 = try? RelayEnvelope.encode(reply.message3, from: pair.p, to: pair.e, kind: .data) {
                answered = (payload, message3, reply.pairSecret)
            }
            guard let answered, answered.message2 == payload else { return false }
            routes.assumeIsolated { $0.keepSending(answered.message3, credentialID: pair.credential, nodeID: nodeID) }
            return true
        }
        guard kind == .data, let answered, let clear = handshake.open(payload) else { return false }
        finish(clear, answered.pairSecret)
        return true
    }

    private func finish(_ clear: Data, _ pairSecret: Data) {
        let record = Data(clear.prefix(recordSize)), certificate = Data(clear.dropFirst(recordSize))
        guard record.count == recordSize, record.prefix(160) == ticket.prefix(160),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: inviterSigningKey),
              key.isValidSignature(record.suffix(64), for: pair.body),
              let body = try? routes.store.verifyCertificate(certificate),
              body.dropFirst(32).prefix(32) == inviterSigningKey, body.dropFirst(64).prefix(32) == inviterKey else {
            close()
            return onFailed(RelayError.confirmationFailed)
        }
        (handshake, answered) = (nil, nil)
        routes.assumeIsolated { $0.keepSending(nil, credentialID: pair.credential) }
        let new = RelayNewPair(record: record, peerCertificate: certificate, peerKey: inviterKey, pairSecret: pairSecret)
        Task {
            // The connections stay open meanwhile, so that the new pair can use them.
            do { try await onPaired(new) } catch { onFailed(error) }
            close()
        }
    }
}
