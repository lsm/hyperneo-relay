import CryptoKit
import Foundation
import Testing
@testable import RelaySDK

private struct ConnectVectors {
    let core: CoreVectors, testKey: TestCoreKey, messages: Fixture, node: Fixture
    let key: Curve25519.Signing.PrivateKey
    var certificate: Data { core.named("endpoint cert").signed }
    var revocations: Data { core.named("revocation list").signed }

    init() throws {
        let file = try #require(Bundle.module.url(forResource: "e2e-relay-v1-vectors", withExtension: "json", subdirectory: "Fixtures"))
        let json = Fixture(try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any]))
        core = try CoreVectors()
        testKey = try TestCoreKey()
        messages = json["messages"]
        node = json["routing"]["node"]
        key = try .init(rawRepresentation: Data(repeating: 2, count: 32))
    }

    /// Re-signs the vector node list so node 03 carries the vector node's real signing key.
    func nodeList(issuedAt: Int64, proved: Bool = true) throws -> Data {
        var body = decodeFixtureHex(core.named("node list").expected)
        let id = try #require(body.range(of: Data(repeating: 3, count: 32) + Data(repeating: 4, count: 32)))
        if proved { body.replaceSubrange(id.lowerBound + 32..<id.upperBound, with: node.bytes("signing_public_key")) }
        for (offset, time) in [(8, issuedAt), (16, issuedAt + 86_400)] {
            body.replaceSubrange(offset..<offset + 8, with: withUnsafeBytes(of: time.bigEndian) { Data($0) })
        }
        return try testKey.sign(body, domain: "relay-v1/node-list\0")
    }

    func store(_ directory: URL, snapshot: Data, now: Int64 = 1_800_000_100) throws -> RelayListStore {
        try RelayListStore(directory: directory, trusted: core.trusted + [testKey.publicKey], snapshot: snapshot, now: { now })
    }

    /// Plays the node side of the A2 vectors on loopback. Returns the result and every message the client sent.
    /// With `early`, a `route` that follows `authenticate`, the node answers `get_lists` and `authenticate` only after it.
    func connect(_ store: RelayListStore, lists: String = "", asks: Bool = false, early: Bool = false,
                 timeout: Duration = .seconds(10)) async throws -> (Result<Data, Error>, [NSDictionary]) {
        let (listener, ports, connections) = try loopback()
        defer { listener.cancel() }
        var portIterator = ports.makeAsyncIterator()
        let port = try #require(try await portIterator.next())
        let url = try #require(URL(string: "ws://127.0.0.1:\(port)/v1/connect"))
        let challenge = String(decoding: try JSONSerialization.data(withJSONObject: messages["challenge"].fields), as: UTF8.self)
        let route = #"{"type":"route"}"#, ready = #"{"type":"ready"}"#
        let replies = ["hello": [challenge] + (asks ? [#"{"type":"get_lists"}"#] : []), "get_lists": early ? [] : [lists],
                       "authenticate": early ? [] : [ready], "route": [lists, ready]]
        let server = Task {
            var iterator = connections.makeAsyncIterator(), sent: [Data] = []
            let connection = try #require(await iterator.next())
            defer { connection.cancel() }
            connection.start(queue: .global())
            while let data = try? await receive(on: connection),
                  let message = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                sent.append(data)
                for reply in replies[message["type"] as! String] ?? [] { try? await send(reply, on: connection) }
            }
            return sent
        }
        let result: Result<Data, Error>
        do {
            let ready = try await RelaySocket.connect(to: url, store: store, certificate: certificate, signedBy: key,
                                                      timeout: timeout, nonce: Data(repeating: 7, count: 32),
                                                      early: { _ in early ? [.string(route)] : [] })
            ready.socket.close()
            result = .success(ready.nodeID)
        } catch { result = .failure(error) }
        return (result, try await server.value.map { try JSONSerialization.jsonObject(with: $0) as! NSDictionary })
    }
}

private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

private func listsMessage(_ nodes: Data, _ revocations: Data, size: Int = 0) -> String {
    let text = #"{"type":"lists","node_list":"\#(hex(nodes))","revocations":"\#(hex(revocations))"}"#
    return text + String(repeating: " ", count: max(0, size - text.utf8.count))
}

@Test(.timeLimit(.minutes(1))) func nodeConnectionFollowsVectors() async throws {
    let vectors = try ConnectVectors(), directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = try vectors.store(directory, snapshot: vectors.nodeList(issuedAt: 1_800_000_000))
    _ = try store.updateRevocations(vectors.revocations)
    let lists = listsMessage(try vectors.nodeList(issuedAt: 1_800_000_300), vectors.revocations)
    let (result, sent) = try await vectors.connect(store, lists: lists)
    #expect(try result.get() == vectors.node.bytes("node_id"))
    #expect(store.currentNodes?.issuedAt == 1_800_000_300)

    try #require(sent.count == 3)
    #expect(sent[0] == vectors.messages["hello"].fields as NSDictionary)
    #expect(sent[1] == ["type": "get_lists"])
    // CryptoKit randomizes Ed25519 signatures, so check both signatures over the same bytes.
    let expected = vectors.messages["authenticate"], authenticate = Fixture(sent[2] as! [String: Any])
    #expect(authenticate.fields.count == 3)
    #expect(authenticate.fields["type"] as? String == "authenticate")
    #expect(authenticate.bytes("certificate") == expected.bytes("certificate"))
    let proof = Data("relay-v1/connect\0".utf8) + vectors.certificate.prefix(32) + vectors.node.bytes("challenge")
        + vectors.node.bytes("node_id")
    for message in [expected, authenticate] {
        #expect(vectors.key.publicKey.isValidSignature(message.bytes("signature"), for: proof))
    }
}

@Test(.timeLimit(.minutes(1))) func nodeConnectionSendsWithoutWaitingForNewerListsOrReady() async throws {
    let vectors = try ConnectVectors(), directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = try vectors.store(directory, snapshot: vectors.nodeList(issuedAt: 1_800_000_000))
    _ = try store.updateRevocations(vectors.revocations)
    let lists = listsMessage(try vectors.nodeList(issuedAt: 1_800_000_300), vectors.revocations)
    let (result, sent) = try await vectors.connect(store, lists: lists, early: true)
    #expect(try result.get() == vectors.node.bytes("node_id"))
    #expect(sent.map { $0["type"] as? String } == ["hello", "get_lists", "authenticate", "route"])
    #expect(store.currentNodes?.issuedAt == 1_800_000_300)
}

/// A certificate renewed after a revocation needs the node's newer list before it can be used.
@Test(.timeLimit(.minutes(1))) func nodeConnectionWaitsForTheListItsCertificateNeeds() async throws {
    let vectors = try ConnectVectors(), directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let snapshot = try vectors.nodeList(issuedAt: 1_800_000_000), store = try vectors.store(directory, snapshot: snapshot)
    let old = integer(UInt64(1)) + integer(Int64(1_800_000_000)) + Data(count: 12)
    _ = try store.updateRevocations(vectors.testKey.sign(old, domain: "relay-v1/revocations\0"))
    let (result, sent) = try await vectors.connect(store, lists: listsMessage(snapshot, vectors.revocations))
    #expect(try result.get() == vectors.node.bytes("node_id"))
    #expect(sent.map { $0["type"] as? String } == ["hello", "get_lists", "authenticate"])
}

/// The newer list names node 03 with another key, so the node is refused although the older one proved it.
@Test(.timeLimit(.minutes(1))) func nodeConnectionRefusesANodeThatNewerListsDrop() async throws {
    let vectors = try ConnectVectors(), directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = try vectors.store(directory, snapshot: vectors.nodeList(issuedAt: 1_800_000_000))
    _ = try store.updateRevocations(vectors.revocations)
    let dropped = try vectors.nodeList(issuedAt: 1_800_000_300, proved: false)
    let (result, _) = try await vectors.connect(store, lists: listsMessage(dropped, vectors.revocations), early: true)
    #expect(throws: RelayError.unknownNode) { try result.get() }
}

@Test(.timeLimit(.minutes(1))) func nodeConnectionLimitsListsTo4MiB() async throws {
    let vectors = try ConnectVectors(), limit = 4 << 20
    for size in [limit, limit + 1] {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try vectors.store(directory, snapshot: vectors.nodeList(issuedAt: 1_800_000_000))
        let lists = listsMessage(try vectors.nodeList(issuedAt: 1_800_000_300), vectors.revocations, size: size)
        let (result, _) = try await vectors.connect(store, lists: lists)
        #expect((try? result.get()) == (size == limit ? vectors.node.bytes("node_id") : nil))
        #expect(store.currentNodes?.issuedAt == (size == limit ? 1_800_000_300 : 1_800_000_000))
    }
}

@Test(.timeLimit(.minutes(1))) func nodeConnectionAnswersWithoutExpiredNodeList() async throws {
    let vectors = try ConnectVectors(), directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = try vectors.store(directory, snapshot: vectors.nodeList(issuedAt: 1_800_000_000), now: 1_800_100_000)
    _ = try store.updateRevocations(vectors.revocations)
    let (result, sent) = try await vectors.connect(store, lists: #"{"type":"error","code":"lists_required"}"#, asks: true)
    #expect(throws: RelayError.rejected("lists_required")) { try result.get() }
    let lists = try #require(sent.first { $0["type"] as? String == "lists" })
    #expect(lists == ["type": "lists", "revocations": hex(vectors.revocations)])
}

@Test(.timeLimit(.minutes(1))) func nodeConnectionReportsUnknownNode() async throws {
    let vectors = try ConnectVectors(), directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let (result, sent) = try await vectors.connect(vectors.store(directory, snapshot: vectors.core.named("node list").signed))
    #expect(throws: RelayError.unknownNode) { try result.get() }
    #expect(sent.last == ["type": "error", "code": "unknown_node"])
}

@Test(.timeLimit(.minutes(1))) func nodeConnectionTimesOutWhenNodeNeverAsks() async throws {
    let vectors = try ConnectVectors(), directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = try vectors.store(directory, snapshot: vectors.nodeList(issuedAt: 1_800_000_350))
    _ = try store.updateRevocations(vectors.revocations)
    let (result, sent) = try await vectors.connect(store, timeout: .seconds(1))
    #expect(throws: (any Error).self) { try result.get() }
    #expect(sent.map { $0["type"] as? String } == ["hello"])
}
