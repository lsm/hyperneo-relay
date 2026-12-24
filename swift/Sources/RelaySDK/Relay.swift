import CryptoKit
import Foundation
import RelayNoise

public enum RelayError: Error, Equatable {
    case invalidMessage, handshakeFailed, confirmationFailed
    case rejected(String)
    /// The node's ID is not in the stored node list with the key that signed its challenge.
    case unknownNode
    /// No node or DNS address carried a complete core response.
    case coreUnreachable
    /// The session ended before the peer acknowledged the message, which it may or may not have received.
    case deliveryUnknown
    case closed
}

public struct RelayPair: Sendable {
    public let credential: Data
    public let e: Data
    public let p: Data

    public init(credential: Data, e: Data, p: Data) throws {
        guard [credential, e, p].allSatisfy({ $0.count == 32 }), e != p else {
            throw RelayError.invalidMessage
        }
        self.credential = credential
        self.e = e
        self.p = p
    }

    public var body: Data { Data("relay-v0/pair\0".utf8) + credential + e + p }
}

public struct RelayPeer: Sendable {
    public let signing: Data
    public let encryption: Data
}

func endpointID(_ key: Curve25519.Signing.PublicKey) -> Data {
    Data(SHA256.hash(data: key.rawRepresentation))
}

private func binding(_ key: Data) -> Data { Data("relay-v0/key-binding\0".utf8) + key }

public final class RelayHandshake {
    public enum Role {
        case initiator(Data), responder
    }

    private let pair: RelayPair
    private let local: Data
    private let initiates: Bool
    private var pairingPSK: Data?
    private let v1: Bool
    private var noise: Noise?
    private var completed: ContinuousClock.Instant?

    public convenience init(pair: RelayPair, secret: Data, role: Role, psk: Data? = nil) throws {
        try self.init(pair: pair, secret: secret, role: role, psk: psk, ephemeral: nil)
    }

    public convenience init(pair: RelayPair, secret: Data, role: Role, pairSecret: Data) throws {
        try self.init(pair: pair, secret: secret, role: role, psk: pairSecret, ephemeral: nil, v1: true)
    }

    init(pair: RelayPair, secret: Data, role: Role, psk: Data?, ephemeral: Data?, v1: Bool = false) throws {
        let peer: Data? = if case .initiator(let key) = role { key } else { nil }
        guard secret.count == 32, !v1 || psk != nil,
              [peer, psk, ephemeral].compactMap({ $0 }).allSatisfy({ $0.count == 32 }) else {
            throw RelayError.handshakeFailed
        }
        self.pair = pair
        local = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret).publicKey.rawRepresentation
        initiates = peer != nil
        pairingPSK = v1 ? nil : psk
        self.v1 = v1
        noise = try Noise(secret: secret, peer: peer, psk: psk, ephemeral: ephemeral, body: pair.body)
    }

    public func write() throws -> Data {
        try step(completes: !initiates) { try $0.run(RELAY_NOISE_WRITE, capacity: initiates ? 96 : 48) }
    }

    /// A v1 initiator that throws here stays ready for the genuine message 2.
    public func read(_ data: Data) throws {
        _ = try step(completes: initiates) { noise in
            guard data.count == (initiates ? 48 : 96) else { throw RelayError.handshakeFailed }
            return try noise.run(RELAY_NOISE_READ, data, capacity: 0)
        }
    }

    public func confirmation(signedBy signer: Curve25519.Signing.PrivateKey) throws -> Data {
        let pairing = pairingPSK != nil
        let noise = try take(failure: .handshakeFailed)
        guard pairing, initiates, endpointID(signer.publicKey) == pair.p else { throw RelayError.handshakeFailed }
        return try noise.run(RELAY_NOISE_SEAL, confirmationFrame(pair, local, signer), capacity: 176)
    }

    public func accept(_ frame: Data, pending: Data, signedBy signer: Curve25519.Signing.PrivateKey) throws
        -> (peer: RelayPeer, signature: Data)
    {
        let pairing = pairingPSK != nil
        let noise = try take(failure: .confirmationFailed)
        guard pairing, !initiates, frame.count == 176, endpointID(signer.publicKey) == pair.e,
              let clear = try? noise.run(RELAY_NOISE_OPEN, frame, capacity: 160),
              let remote = try? noise.run(RELAY_NOISE_PEER, capacity: 32),
              let peer = verifyConfirmation(clear, remote: remote, pair: pair, pending: pending)
        else { throw RelayError.confirmationFailed }
        return (peer, try signer.signature(for: pair.body))
    }

    /// Return the v1 initiator session and the heartbeat to send immediately.
    public func startSession(pinnedTo pin: Data, heartbeat: Data) throws -> (session: RelaySession, heartbeat: Data) {
        guard v1, initiates, heartbeat.count == 73, heartbeat.first == 2 else { throw RelayError.handshakeFailed }
        let session = try makeSession(pinnedTo: pin)
        return (session, try session.sealV1(heartbeat))
    }

    public func session(pinnedTo pin: Data) throws -> RelaySession {
        guard !v1 || !initiates else { throw RelayError.handshakeFailed }
        return try makeSession(pinnedTo: pin)
    }

    private func makeSession(pinnedTo pin: Data) throws -> RelaySession {
        let pairing = pairingPSK != nil
        let noise = try take(failure: .handshakeFailed)
        guard !pairing, let completed, try noise.run(RELAY_NOISE_PEER, capacity: 32) == pin else {
            throw RelayError.handshakeFailed
        }
        return RelaySession(noise: noise, started: completed, v1: v1, provisional: v1 && !initiates)
    }

    private func take(failure: RelayError) throws -> Noise {
        defer {
            noise = nil
            pairingPSK = nil
        }
        guard let noise, completed != nil else { throw failure }
        return noise
    }

    private func step(completes: Bool, _ action: (Noise) throws -> Data) throws -> Data {
        guard let noise else { throw RelayError.handshakeFailed }
        do {
            let bytes = try action(noise)
            if completes { completed = .now }
            return bytes
        } catch {
            // Untrusted nodes carry message 2, so a forged one must not end a v1 attempt.
            if !v1 || !initiates {
                self.noise = nil
                pairingPSK = nil
            }
            throw error
        }
    }
}

private func confirmationFrame(_ pair: RelayPair, _ local: Data, _ signer: Curve25519.Signing.PrivateKey) throws -> Data {
    try pair.p + signer.publicKey.rawRepresentation + local + signer.signature(for: binding(local))
}

private func verifyConfirmation(_ frame: Data, remote: Data, pair: RelayPair, pending: Data) -> RelayPeer? {
    guard frame.count == 160, frame.prefix(32) == pair.p,
          let key = try? Curve25519.Signing.PublicKey(rawRepresentation: frame.dropFirst(32).prefix(32)),
          pair.p == endpointID(key), frame.dropFirst(64).prefix(32) == remote,
          key.isValidSignature(frame.suffix(64), for: binding(remote)),
          key.isValidSignature(pending, for: pair.body)
    else { return nil }
    return RelayPeer(signing: key.rawRepresentation, encryption: remote)
}

/// One v1 pairing exchange. Any node can forge messages 2 to 4, so a bad one returns nil and changes nothing.
final class PairingHandshake {
    /// P's message 1 or E's message 2.
    let message: Data
    private let pair: RelayPair, secret: Data, psk: Data, peer: Data, noise: Noise
    /// The ephemeral key in message 1.
    private let first: Data

    /// Starts the exchange at P.
    init(pair: RelayPair, secret: Data, psk: Data, inviterKey: Data, ephemeral: Data? = nil) throws {
        guard [secret, psk, inviterKey].allSatisfy({ $0.count == 32 }) else { throw RelayError.handshakeFailed }
        (self.pair, self.secret, self.psk, peer) = (pair, secret, psk, inviterKey)
        noise = try Noise(secret: secret, peer: inviterKey, psk: psk, ephemeral: ephemeral, body: pair.body)
        message = try noise.run(RELAY_NOISE_WRITE, capacity: 96)
        first = message.prefix(32)
    }

    /// Answers a message 1 at E. Throws unless it comes from the static key in P's certificate.
    init(answering message1: Data, from peer: Data, pair: RelayPair, secret: Data, psk: Data, ephemeral: Data? = nil) throws {
        guard message1.count == 96, [secret, psk].allSatisfy({ $0.count == 32 }) else { throw RelayError.handshakeFailed }
        (self.pair, self.secret, self.psk, self.peer) = (pair, secret, psk, peer)
        noise = try Noise(secret: secret, peer: nil, psk: psk, ephemeral: ephemeral, body: pair.body)
        _ = try noise.run(RELAY_NOISE_READ, message1, capacity: 0)
        message = try noise.run(RELAY_NOISE_WRITE, capacity: 48)
        first = message1.prefix(32)
        guard try noise.run(RELAY_NOISE_PEER, capacity: 32) == peer else { throw RelayError.handshakeFailed }
    }

    /// Reads message 2 at P.
    func finish(_ message2: Data, signedBy signer: Curve25519.Signing.PrivateKey) -> (message3: Data, pairSecret: Data)? {
        guard message2.count == 48, (try? noise.run(RELAY_NOISE_READ, message2, capacity: 0)) != nil,
              let local = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: secret).publicKey.rawRepresentation,
              let message3 = try? noise.run(RELAY_NOISE_SEAL, confirmationFrame(pair, local, signer), capacity: 176)
        else { return nil }
        return (message3, pairSecret(message2.prefix(32)))
    }

    /// Reads message 3 at E and activates the pair with P's signature from the ticket.
    func confirm(_ message3: Data, pending: Data, signedBy signer: Curve25519.Signing.PrivateKey, certificate: Data)
        -> (record: Data, message4: Data, pairSecret: Data)?
    {
        guard message3.count == 176, let clear = open(message3),
              verifyConfirmation(clear, remote: peer, pair: pair, pending: pending) != nil,
              let signature = try? signer.signature(for: pair.body) else { return nil }
        let record = pair.credential + pair.e + pair.p + pending + signature
        guard let message4 = try? noise.run(RELAY_NOISE_SEAL, record + certificate,
                                            capacity: record.count + certificate.count + 16) else { return nil }
        return (record, message4, pairSecret(message.prefix(32)))
    }

    /// Opens the peer's only transport message, message 3 or 4, which has nonce 0.
    func open(_ frame: Data) -> Data? {
        guard frame.count >= 16 else { return nil }
        return try? noise.run(RELAY_NOISE_OPEN_AT, Data(count: 8) + frame, capacity: frame.count - 16)
    }

    private func pairSecret(_ second: Data) -> Data {
        let info = Data("relay-v1/pair-secret\0".utf8) + pair.credential + pair.e + pair.p + first + second
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: psk), salt: Data(),
                                      info: info, outputByteCount: 32).withUnsafeBytes { Data($0) }
    }
}

public final class RelaySession {
    private static let maxChunk = 65_519
    private static let limit = 1 << 32
    private var noise: Noise?
    private let started: ContinuousClock.Instant
    private var sent = 0
    private var received = 0
    private let v1: Bool
    private var provisional: Bool
    private var highest = 0
    private var seen: [Int]

    fileprivate init(noise: Noise, started: ContinuousClock.Instant, v1: Bool, provisional: Bool) {
        self.noise = noise
        self.started = started
        self.v1 = v1
        self.provisional = provisional
        seen = v1 ? Array(repeating: -1, count: 2048) : []
    }

    public func close() { noise = nil }

    public func seal(_ plaintext: Data) throws -> [Data] {
        if v1 { return [try sealV1(plaintext)] }
        let count = (max(1, plaintext.count) - 1) / Self.maxChunk + 1
        return try transfer { noise in
            guard count <= Self.limit - sent else { throw RelayError.handshakeFailed }
            let frames = try (0..<count).map { number in
                let chunk = plaintext.dropFirst(number * Self.maxChunk).prefix(Self.maxChunk)
                return try noise.run(RELAY_NOISE_SEAL, chunk, capacity: chunk.count + 16)
            }
            sent += count
            return frames
        }
    }

    public func open(_ frame: Data) throws -> Data {
        guard !v1 else { throw RelayError.handshakeFailed }
        return try transfer {
            guard (16...65_535).contains(frame.count) else { throw RelayError.handshakeFailed }
            let clear = try $0.run(RELAY_NOISE_OPEN, frame, capacity: frame.count - 16)
            received += 1
            return clear
        }
    }

    /// Call at the provisional deadline to discard an idle session.
    @discardableResult
    public func expireProvisional() -> Bool {
        guard provisional, started.duration(to: .now) >= .seconds(10) else { return false }
        close()
        return true
    }

    fileprivate func sealV1(_ plaintext: Data) throws -> Data {
        expireProvisional()
        // A heartbeat holds no application data, so E may send one before P has proved that it holds the keys.
        guard !provisional || plaintext.count == 73 && plaintext.first == 2 else { throw RelayError.handshakeFailed }
        return try transfer {
            guard plaintext.count <= Self.maxChunk - 8 else { throw RelayError.handshakeFailed }
            var counter = UInt64(sent).bigEndian
            let frame = try withUnsafeBytes(of: &counter) { Data($0) }
                + $0.run(RELAY_NOISE_SEAL, plaintext, capacity: plaintext.count + 16)
            sent += 1
            return frame
        }
    }

    /// Open a v1 frame. A nonmatching key or replay leaves the session unchanged.
    public func openV1(_ frame: Data) throws -> Data? {
        guard v1 else { throw RelayError.handshakeFailed }
        guard !expireProvisional(), let noise, started.duration(to: .now) < .seconds(86_400) else {
            close()
            throw RelayError.handshakeFailed
        }
        guard (24...65_535).contains(frame.count) else { return nil }
        let value = frame.prefix(8).withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(as: UInt64.self)) }
        guard value < Self.limit,
              let clear = try? noise.run(RELAY_NOISE_OPEN_AT, frame, capacity: frame.count - 24)
        else { return nil }
        let counter = Int(value)
        let slot = counter % seen.count
        guard counter > highest - seen.count, seen[slot] != counter else { return nil }
        highest = max(highest, counter)
        seen[slot] = counter
        received = max(received, counter + 1)
        provisional = false
        if received == Self.limit { close() }
        return clear
    }

    private func transfer<T>(_ operation: (Noise) throws -> T) throws -> T {
        guard let noise, started.duration(to: .now) < .seconds(86_400) else {
            close()
            throw RelayError.handshakeFailed
        }
        do {
            let output = try operation(noise)
            if max(sent, received) == Self.limit { close() }
            return output
        } catch {
            close()
            throw error
        }
    }
}

private final class Noise {
    private let handle: OpaquePointer

    init(secret: Data, peer: Data?, psk: Data?, ephemeral: Data?, body: Data) throws {
        let state = secret.withUnsafeBytes { secretBytes in
            (peer ?? Data()).withUnsafeBytes { peerBytes in
                (psk ?? Data()).withUnsafeBytes { pskBytes in
                    (ephemeral ?? Data()).withUnsafeBytes { ephemeralBytes in
                        body.withUnsafeBytes { bodyBytes in
                            relay_noise_create(
                                secretBytes.bindMemory(to: UInt8.self).baseAddress,
                                peer.flatMap { _ in peerBytes.bindMemory(to: UInt8.self).baseAddress },
                                psk.flatMap { _ in pskBytes.bindMemory(to: UInt8.self).baseAddress },
                                ephemeral.flatMap { _ in ephemeralBytes.bindMemory(to: UInt8.self).baseAddress },
                                bodyBytes.bindMemory(to: UInt8.self).baseAddress, bodyBytes.count)
                        }
                    }
                }
            }
        }
        guard let state else { throw RelayError.handshakeFailed }
        handle = state
    }

    deinit { relay_noise_free(handle) }

    func run(_ operation: RelayNoiseOperation, _ input: Data = Data(), capacity: Int) throws -> Data {
        var output = Data(count: capacity)
        let length = input.withUnsafeBytes { input in
            output.withUnsafeMutableBytes { output in
                relay_noise_run(handle, operation, input.bindMemory(to: UInt8.self).baseAddress, input.count,
                                output.bindMemory(to: UInt8.self).baseAddress, output.count)
            }
        }
        guard length >= 0 else { throw RelayError.handshakeFailed }
        return Data(output.prefix(Int(length)))
    }
}
