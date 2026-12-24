import CryptoKit
import Foundation

/// The handshake's JSON messages. Absent fields are left out when encoding.
private struct Control: Codable {
    var type: String
    var code: String?
    var nonce: String?
    var challenge: String?
    var nodeID: String?
    var nodeSignature: String?
    var nodeListSequence: UInt64?
    var nodeListIssuedAt: Int64?
    var revocationSequence: UInt64?
    var nodeList: String?
    var revocations: String?
    var certificate: String?
    var signature: String?

    enum CodingKeys: String, CodingKey {
        case type, code, nonce, challenge, revocations, certificate, signature
        case nodeID = "node_id", nodeSignature = "node_signature", nodeList = "node_list"
        case nodeListSequence = "node_list_seq", nodeListIssuedAt = "node_list_issued_at"
        case revocationSequence = "revocation_seq"
    }

    func lists() throws -> SignedLists {
        (try nodeList.map { try bytes(hexadecimal: $0) }, try revocations.map { try bytes(hexadecimal: $0) })
    }
}

extension RelaySocket {
    /// Connects to a listed v1 node: checks its signed challenge against the stored node list,
    /// exchanges lists once before authentication, then authenticates. Returns after `ready`.
    /// The socket closes when the store's current list drops the node or expires.
    nonisolated(nonsending) public static func connect(
        to node: RelayNode, store: RelayListStore, certificate: Data, signedBy signer: Curve25519.Signing.PrivateKey,
        timeout: Duration = .seconds(10)
    ) async throws -> (socket: RelaySocket, nodeID: Data) {
        guard let url = RelayDialing().nodeURL(node) else { throw RelayError.invalidMessage }
        return try await connect(to: url, store: store, certificate: certificate, signedBy: signer, timeout: timeout)
    }

    nonisolated(nonsending) static func connect(
        to url: URL, store: RelayListStore, certificate: Data, signedBy signer: Curve25519.Signing.PrivateKey,
        timeout: Duration = .seconds(10), nonce: Data = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) },
        dialing: RelayDialing = RelayDialing(),
        early: @Sendable (_ nodeID: Data) async -> [URLSessionWebSocketTask.Message] = { _ in [] }
    ) async throws -> (socket: RelaySocket, nodeID: Data) {
        try await open(url, within: timeout, on: dialing.clock) { connection in
            let nodeID = try await connection.authenticate(store: store, certificate: certificate, signer: signer, nonce: nonce,
                                                             dialing: dialing, early: early)
            return (connection, nodeID)
        }
    }

    /// Fetches lists from a listed node without authenticating to it.
    static func fetchLists(from url: URL, held: HeldLists, clock: any Clock<Duration>) async throws -> SignedLists {
        try await open(url, within: .seconds(10), on: clock) { connection in
            _ = try await connection.greet(held, nonce: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) })
            try await connection.send(Control(type: "get_lists"))
            var message = try await connection.receiveControl()
            if message.type == "get_lists" {
                try await connection.answer(with: held.signed)
                message = try await connection.receiveControl()
            }
            guard message.type == "lists" else { throw RelayError.invalidMessage }
            connection.close()
            return try message.lists()
        }
    }

    /// Opens `/v1/connect` for `run` and closes it on failure, at the deadline or on cancellation.
    private nonisolated(nonsending) static func open<T>(
        _ url: URL, within limit: Duration, on clock: any Clock<Duration>,
        _ run: nonisolated(nonsending) (RelaySocket) async throws -> T
    ) async throws -> T {
        // Lists may also arrive after authentication, so the 4 MiB limit stays for the whole connection.
        let connection = RelaySocket(url: url, maximumMessageSize: 4 << 20)
        do {
            return try await RelaySDK.within(limit, on: clock, stop: connection.close) { try await run(connection) }
        } catch {
            if error as? RelayError == .unknownNode {
                try? await connection.send(Control(type: "error", code: "unknown_node"))
            }
            connection.close()
            throw error
        }
    }

    /// Sends `hello` and returns the node's challenge once a listed key is shown to have signed it.
    private func greet(_ held: HeldLists, nonce: Data) async throws
        -> (nodeID: Data, key: Data, random: Data, version: (UInt64, Int64), revocationSequence: UInt64)
    {
        try await send(Control(type: "hello", nonce: hexadecimal(nonce), nodeListSequence: held.version.0,
                               nodeListIssuedAt: held.version.1, revocationSequence: held.revocationSequence))

        let challenge = try await receiveControl()
        guard challenge.type == "challenge", let sequence = challenge.nodeListSequence,
              let issuedAt = challenge.nodeListIssuedAt, let theirRevocations = challenge.revocationSequence
        else { throw RelayError.invalidMessage }
        let nodeID = try bytes(hexadecimal: challenge.nodeID, count: 32)
        let random = try bytes(hexadecimal: challenge.challenge, count: 32)
        let signature = try bytes(hexadecimal: challenge.nodeSignature, count: 64)
        // A node whose ID is not listed, or not with a key that signed this challenge, is unknown.
        guard let proved = held.nodes?.signingKey(of: nodeID),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: proved),
              key.isValidSignature(signature, for: Data("relay-v1/node\0".utf8) + nonce + random)
        else { throw RelayError.unknownNode }
        return (nodeID, proved, random, (sequence, issuedAt), theirRevocations)
    }

    private func answer(with lists: SignedLists) async throws {
        guard lists.nodes != nil || lists.revocations != nil else { return }
        try await send(Control(type: "lists", nodeList: lists.nodes.map(hexadecimal),
                               revocations: lists.revocations.map(hexadecimal)))
    }

    private nonisolated(nonsending) func authenticate(
        store: RelayListStore, certificate: Data, signer: Curve25519.Signing.PrivateKey, nonce: Data,
        dialing: RelayDialing, early: @Sendable (_ nodeID: Data) async -> [URLSessionWebSocketTask.Message]
    ) async throws -> Data {
        let held = store.held, ours = held.signed
        let (nodeID, proved, random, theirs, theirRevocations) = try await greet(held, nonce: nonce)
        // Sequence 0 alone cannot show that a new store holds no revocation list to authenticate against.
        var waiting = store.currentNodes == nil || ours.revocations == nil || theirs > held.version
            || theirRevocations > held.revocationSequence
        // The node re-signs its lists every few minutes. Ours still prove it, and `ready` checks it against newer ones.
        // A certificate renewed after a revocation can need the newer list first.
        let usable = store.currentNodes != nil && (try? store.revocations(for: certificate)) != nil
        // A node with older lists asks right after its challenge and refuses authentication
        // until it has current ones, so answer it first. The timeout covers a node that never asks.
        var expected = ours.nodes != nil && held.version > theirs
            || ours.revocations != nil && held.revocationSequence > theirRevocations
        var served = false, authenticated = false
        func requireListed() throws {
            guard store.currentNodes != nil else { throw RelayCoreError.listsRequired }
            guard store.discoveryNodes?.signingKey(of: nodeID) == proved else { throw RelayError.unknownNode }
        }
        if waiting { try await send(Control(type: "get_lists")) }
        while true {
            if !waiting || usable, !expected, !authenticated {
                try requireListed()
                _ = try store.revocations(for: certificate)
                let proof = Data("relay-v1/connect\0".utf8) + certificate.prefix(32) + random + nodeID
                try await send(Control(type: "authenticate", certificate: hexadecimal(certificate),
                                       signature: hexadecimal(signer.signature(for: proof))))
                authenticated = true
                // The node takes messages in order, so these need not wait for `ready`. A refusal closes the connection.
                for message in await early(nodeID) { enqueue(message) }
            }
            let message: Control
            do {
                message = try await receiveControl()
            } catch RelayError.rejected("lists_required") where waiting && store.currentNodes != nil {
                // An over-budget peer cannot share lists. Authentication still checks the floor.
                waiting = false
                continue
            }
            switch message.type {
            case "get_lists" where !served:
                served = true
                expected = false
                try await answer(with: store.held.signed)
            case "lists" where waiting:
                waiting = false
                try store.save(message.lists())
            case "ready" where authenticated:
                try requireListed()
                lists.withLock { $0 = (store, 0) }
                await store.refresh.add(self, id: nodeID, key: proved, store: store, dialing: dialing)
                return nodeID
            default:
                throw RelayError.invalidMessage
            }
        }
    }

    /// Sends without waiting, so a node that has stopped reading cannot hold up the caller.
    func askForLists() {
        lists.withLock { $0?.unanswered += 1 }
        Task { try? await send(Control(type: "get_lists")) }
    }

    /// Handles a v1 node's list message after `ready`. Returns false for any other message.
    func takesListMessage(_ text: String) -> Bool {
        guard let store = lists.withLock({ $0?.store }),
              let message = try? JSONDecoder().decode(Control.self, from: Data(text.utf8)) else { return false }
        switch message.type {
        case "get_lists":
            Task { try? await answer(with: store.held.signed) }
        case "lists":
            let asked = lists.withLock { lists in
                guard let unanswered = lists?.unanswered, unanswered > 0 else { return false }
                lists?.unanswered -= 1
                return true
            }
            // A broken reply cannot extend the lifetime of the stored list.
            if asked { try? store.save(message.lists()) }
        default:
            return false
        }
        return true
    }

    private func send(_ message: Control) async throws {
        try await send(.string(String(decoding: JSONEncoder().encode(message), as: UTF8.self)))
    }

    private func receiveControl() async throws -> Control {
        guard case .string(let text) = try await receiveMessage(),
              let message = try? JSONDecoder().decode(Control.self, from: Data(text.utf8))
        else { throw RelayError.invalidMessage }
        if message.type == "error", let code = message.code { throw RelayError.rejected(code) }
        return message
    }
}
