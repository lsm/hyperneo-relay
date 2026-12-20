import CryptoKit
import Foundation
import Network
import Testing
@testable import RelaySDK

func send(_ text: String, on connection: NWConnection) async throws {
    try await send(Data(text.utf8), opcode: .text, on: connection)
}

func send(_ data: Data, opcode: NWProtocolWebSocket.Opcode, on connection: NWConnection) async throws {
    try await withCheckedThrowingContinuation { (result: CheckedContinuation<Void, Error>) in
        let metadata = NWProtocolWebSocket.Metadata(opcode: opcode)
        let context = NWConnection.ContentContext(identifier: "relay", metadata: [metadata])
        connection.send(content: data, contentContext: context, isComplete: true, completion: .contentProcessed {
            if let error = $0 { result.resume(throwing: error) } else { result.resume() }
        })
    }
}

func receive(on connection: NWConnection) async throws -> Data {
    try await withCheckedThrowingContinuation { result in
        connection.receiveMessage { data, _, _, error in
            if let error { result.resume(throwing: error) }
            else if let data { result.resume(returning: data) }
            else { result.resume(throwing: NWError.posix(.ECONNRESET)) }
        }
    }
}

func loopback() throws -> (NWListener, AsyncThrowingStream<UInt16, Error>, AsyncStream<NWConnection>) {
    let tcp = NWParameters.tcp
    tcp.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    tcp.defaultProtocolStack.applicationProtocols.insert(NWProtocolWebSocket.Options(), at: 0)
    let listener = try NWListener(using: tcp)
    let (ports, port) = AsyncThrowingStream<UInt16, Error>.makeStream()
    let (connections, connection) = AsyncStream<NWConnection>.makeStream()
    listener.stateUpdateHandler = { state in
        switch state {
        case .ready:
            if let value = listener.port { port.yield(value.rawValue) }
            port.finish()
        case .failed(let error):
            port.finish(throwing: error)
            connection.finish()
        case .cancelled:
            port.finish()
            connection.finish()
        default: break
        }
    }
    listener.newConnectionHandler = { connection.yield($0) }
    listener.start(queue: .global())
    return (listener, ports, connections)
}

@Test(.timeLimit(.minutes(1))) func webSocketChallenge() async throws {
    let fixture = try Fixture()
    let (listener, ports, connections) = try loopback()
    defer { listener.cancel() }
    var portIterator = ports.makeAsyncIterator()
    let port = try #require(try await portIterator.next())
    let url = try #require(URL(string: "ws://127.0.0.1:\(port)/v1/connect"))
    let e = fixture["e"]
    let p = fixture["p"]
    let frame = try RelayEnvelope.encode(Data("fixture".utf8), from: e.bytes("id"), to: p.bytes("id"), kind: .data)
    #expect(throws: RelayError.invalidMessage) {
        try RelayEnvelope.open(frame, from: p.bytes("id"), to: e.bytes("id"), kind: .data)
    }
    #expect(throws: RelayError.invalidMessage) {
        try RelayEnvelope.open(frame, from: e.bytes("id"), to: p.bytes("id"), kind: .handshake)
    }
    #expect(throws: RelayError.invalidMessage) {
        try RelayEnvelope.open(Data(frame.dropLast()), from: e.bytes("id"), to: p.bytes("id"), kind: .data)
    }
    let challenge = fixture.fields["challenge"] as! String
    let expectedID = e.fields["id"] as! String
    let challengeBody = fixture.bytes("challenge_body")
    let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: e.bytes("signing_public"))
    #expect(publicKey.isValidSignature(fixture.bytes("challenge_signature"), for: challengeBody))
    let ready = #"{"type":"ready"}"#
    let combiningMark = "\u{0301}"
    let rejected: [(String, RelayError)] = [
        (#"{"type":"error","code":"revoked"}"#, .rejected("revoked")),
        (#"{"type":"\#(combiningMark)","type":"ready"}"#, .invalidMessage),
        (#"{"type":"error","code":"\#(combiningMark)","type":"error"}"#, .invalidMessage),
        (#"{"code":"\#(combiningMark)","type":"error"}"#, .rejected(combiningMark)),
    ]
    let server = Task {
        var iterator = connections.makeAsyncIterator()
        for reply in [ready] + rejected.map(\.0) {
            let connection = try #require(await iterator.next())
            defer { connection.cancel() }
            connection.start(queue: .global())
            try await send(#"{"type":"challenge","challenge":"\#(challenge)"}"#, on: connection)
            let response = try await receive(on: connection)
            let authentication = try JSONDecoder().decode([String: String].self, from: response)
            #expect(authentication.count == 3)
            #expect(authentication["type"] == "authenticate")
            #expect(authentication["endpoint_id"] == expectedID)
            let signature = try #require(authentication["signature"])
            #expect(signature.utf8.count == 128)
            #expect(signature.utf8.allSatisfy { ("0123456789abcdef".utf8).contains($0) })
            #expect(publicKey.isValidSignature(decodeFixtureHex(signature), for: challengeBody))
            try await send(reply, on: connection)
            if reply == ready {
                #expect(try await receive(on: connection) == frame)
                try await send(frame, opcode: .binary, on: connection)
            }
            _ = try? await receive(on: connection)
        }
    }
    defer { server.cancel() }
    let signer = try e.signer()
    let client = try await RelaySocket.connect(to: url, signedBy: signer)
    defer { client.close() }
    try await client.send(frame)
    #expect(try await client.receive() == frame)
    client.close()
    for (_, error) in rejected {
        await #expect(throws: error) { try await RelaySocket.connect(to: url, signedBy: signer) }
    }
    try await server.value
    print("Swift WebSocket: signed challenge, ready round trip, revoked, duplicate keys rejected, Unicode error accepted")
}
