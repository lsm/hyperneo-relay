#if os(macOS)
import CryptoKit
import Foundation
import Network
import Testing
@testable import RelaySDK

private let getLists = #"{"type":"get_lists"}"#

/// A client connected to this file's node while the core is offline. Its node list expires
/// `remaining` seconds after the clock starts. The client's own clock runs `slow` seconds behind.
private struct Outage {
    let lists: TestLists, clock = TestClock(), store: RelayListStore, socket: RelaySocket
    /// Every message the client sends after it authenticates.
    let sent: AsyncStream<String>
    private let listener: NWListener, node: NWConnection, directory = temporaryDirectory()

    init(remaining: Int64, slow: Int64 = 0) async throws {
        let lists = try TestLists(), clock = self.clock
        let started = lists.now + 3_600 - remaining - slow
        let store = try RelayListStore(
            directory: directory, coreURL: URL(string: "https://localhost:1"), trusted: [lists.core.publicKey],
            snapshot: lists.signed([2]), now: { started + clock.elapsed.components.seconds })
        _ = try store.updateRevocations(lists.core.sign(
            integer(UInt64(1)) + integer(lists.now) + Data(count: 12), domain: "relay-v1/revocations\0"))
        let key = Curve25519.Signing.PrivateKey()
        let identity = endpointID(key.publicKey) + key.publicKey.rawRepresentation + Data(count: 64) + [1]
        let validity = integer(started - 60) + integer(started + 3_600) + integer(UInt64(1))
        let certificate = try lists.core.sign(identity + validity, domain: "relay-v1/endpoint-cert\0")

        let (listener, ports, connections) = try loopback()
        var portIterator = ports.makeAsyncIterator()
        let port = try #require(try await portIterator.next())
        let accepted = Task {
            var iterator = connections.makeAsyncIterator()
            let connection = try #require(await iterator.next())
            connection.start(queue: .global())
            let hello = try #require(JSONSerialization.jsonObject(with: await receive(on: connection)) as? [String: Any])
            try await send(lists.challenge(to: hello, revocationSequence: 1), on: connection)
            _ = try await receive(on: connection)
            try await send(#"{"type":"ready"}"#, on: connection)
            return connection
        }
        var dialing = RelayDialing()
        dialing.clock = clock
        let url = try #require(URL(string: "ws://127.0.0.1:\(port)/v1/connect"))
        socket = try await RelaySocket.connect(to: url, store: store, certificate: certificate, signedBy: key, dialing: dialing).socket
        let node = try await accepted.value
        let (sent, record) = AsyncStream<String>.makeStream()
        Task {
            while let data = try? await receive(on: node) { record.yield(String(decoding: data, as: UTF8.self)) }
            record.finish()
        }
        (self.lists, self.store, self.listener, self.node, self.sent) = (lists, store, listener, node, sent)
    }

    func close() {
        socket.close()
        node.cancel()
        listener.cancel()
        try? FileManager.default.removeItem(at: directory)
    }

    func fromNode(_ text: String) async throws { try await send(text, on: node) }

    func reply(_ nodeList: Data) async throws {
        try await fromNode(#"{"type":"lists","node_list":"\#(hexadecimal(nodeList))"}"#)
    }

    /// The node's next frame reaches the caller, with no list message before it.
    func expectOpen() async throws {
        let frame = Data("frame".utf8)
        try await send(frame, opcode: .binary, on: node)
        #expect(try await socket.receive() == frame)
    }
}

/// S12 re-signs the list just after the periodic request, S13 shortly before the list expires.
@Test(.timeLimit(.minutes(1)), arguments: [("S12", 300), ("S13", 480)])
func nodeConnectionSurvivesCoreOutageWithReissuedList(scenario: String, reissue: Int) async throws {
    let outage = try await Outage(remaining: 210)
    defer { outage.close() }
    let latest = try outage.lists.signed([2], age: -100)
    var current = try outage.lists.signed([2]), sent = outage.sent.makeAsyncIterator()
    #expect(await sent.next() == getLists)
    try await outage.reply(current)
    for seconds in stride(from: 60, through: 540, by: 60) {
        try await outage.clock.fire(at: seconds)
        if seconds == 300 {
            #expect(await sent.next() == getLists)
            try await outage.reply(current)
        }
        if seconds == reissue { current = latest }
    }
    // The stored list stopped being acceptable at 510 seconds. The final request brings the reissue.
    #expect(await sent.next() == getLists)
    try await outage.expectOpen()
    #expect(outage.store.currentNodes == nil)
    try await outage.reply(current)
    try await outage.expectOpen()
    #expect(outage.store.currentNodes?.issuedAt == outage.lists.now + 100)
    // Reaching 600 shows that the eviction due at 550 was called off.
    try await outage.clock.fire(at: 600)
    try await outage.expectOpen()
    print("\(scenario): the reissued list kept the open connection")
}

@Test(.timeLimit(.minutes(1))) func nodeConnectionS31ClosesWithin660SecondsOnASlowClock() async throws {
    // The connection starts 359 seconds after the list's not_after.
    let outage = try await Outage(remaining: -359, slow: 300)
    defer { outage.close() }
    var sent = outage.sent.makeAsyncIterator()
    #expect(await sent.next() == getLists)
    for seconds in [60, 120, 180, 240] { try await outage.clock.fire(at: seconds) }
    try await outage.expectOpen()
    try await outage.clock.fire(at: 300)
    #expect(await sent.next() == getLists)
    try await outage.expectOpen()
    try await outage.clock.fire(at: 301)
    await #expect(throws: (any Error).self) { try await outage.socket.receive() }
    print("S31: closed 660 seconds after not_after")
}

@Test(.timeLimit(.minutes(1))) func nodeConnectionAnswersLaterListRequests() async throws {
    let outage = try await Outage(remaining: 210)
    defer { outage.close() }
    var sent = outage.sent.makeAsyncIterator()
    #expect(await sent.next() == getLists)
    try await outage.fromNode(getLists)
    try await outage.expectOpen()
    let answer = try #require(await sent.next())
    #expect(answer.contains(#""type":"lists""#))
    #expect(answer.contains(hexadecimal(try #require(outage.store.held.signed.nodes))))
}
#endif
