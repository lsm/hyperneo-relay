import CryptoKit
import Foundation
import Testing
@testable import RelaySDK

struct Fixture {
    let fields: [String: Any]

    init(_ fields: [String: Any]) { self.fields = fields }
    init() throws {
        let file = try #require(Bundle.module.url(forResource: "e2e-relay-vectors", withExtension: "json", subdirectory: "Fixtures"))
        fields = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
    }

    subscript(_ key: String) -> Fixture { Fixture(fields[key] as! [String: Any]) }

    func bytes(_ key: String) -> Data {
        decodeFixtureHex(fields[key] as! String)
    }

    func signer() throws -> Curve25519.Signing.PrivateKey {
        try .init(rawRepresentation: bytes("signing_seed"))
    }

    func pair(for vector: Fixture) throws -> RelayPair {
        try RelayPair(credential: bytes("credential_id"), e: self["e"].bytes("id"),
                      p: Data(vector.bytes("pair_body").suffix(32)))
    }

    func data(_ index: Int) -> Fixture { Fixture((fields["data"] as! [[String: Any]])[index]) }
}

func decodeFixtureHex(_ text: String) -> Data {
    let ascii = Array(text.utf8)
    return Data(stride(from: 0, to: ascii.count, by: 2).map {
        UInt8(String(decoding: ascii[$0...($0 + 1)], as: UTF8.self), radix: 16)!
    })
}

func payload(_ envelope: Data, from: Data, to: Data, kind: RelayKind) throws -> Data {
    let payload = try RelayEnvelope.open(envelope, from: from, to: to, kind: kind)
    #expect(try RelayEnvelope.encode(payload, from: from, to: to, kind: kind) == envelope)
    return payload
}

private func sessionVectors() throws -> Fixture {
    let file = try #require(Bundle.module.url(forResource: "e2e-relay-v1-session-vectors",
                                              withExtension: "json", subdirectory: "Fixtures"))
    return Fixture(try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any]))
}

@Test func pairingVectors() throws {
    let fixture = try Fixture()
    let e = fixture["e"]
    let p = fixture["p"]
    var accepted = 0
    var rejected = 0
    for (name, record) in fixture["pairing_cases"].fields {
        let vector = Fixture(record as! [String: Any])
        let pair = try fixture.pair(for: vector)
        let phone = try RelayHandshake(
            pair: pair, secret: p.bytes("static_seed"), role: .initiator(e.bytes("static_public")),
            psk: vector.bytes("psk_at_p"), ephemeral: vector.bytes("p_ephemeral_seed"))
        let computer = try RelayHandshake(
            pair: pair, secret: e.bytes("static_seed"), role: .responder,
            psk: fixture.bytes("pairing_psk"), ephemeral: vector.bytes("e_ephemeral_seed"))
        let first = try phone.write()
        #expect(try first == payload(vector.bytes("message_1"), from: pair.p, to: pair.e, kind: .handshake))
        try computer.read(first)
        let second = try computer.write()
        #expect(try second == payload(vector.bytes("message_2"), from: pair.e, to: pair.p, kind: .handshake))
        let confirmation = try payload(vector.bytes("confirmation"), from: pair.p, to: pair.e, kind: .data)
        let pending = vector.bytes("p_signature")
        if name == "valid" {
            try phone.read(second)
            let sent = try phone.confirmation(signedBy: p.signer())
            let result = try computer.accept(confirmation, pending: pending, signedBy: e.signer())
            #expect(result.peer.signing == p.bytes("signing_public"))
            #expect(result.peer.encryption == p.bytes("static_public"))
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: e.bytes("signing_public"))
            #expect(publicKey.isValidSignature(result.signature, for: pair.body))
            #expect(publicKey.isValidSignature(vector["activation"]["request"].bytes("e_signature"), for: pair.body))
            let generated = try RelayHandshake(
                pair: pair, secret: e.bytes("static_seed"), role: .responder,
                psk: fixture.bytes("pairing_psk"), ephemeral: vector.bytes("e_ephemeral_seed"))
            try generated.read(first)
            _ = try generated.write()
            let roundTrip = try generated.accept(sent, pending: pending, signedBy: e.signer())
            #expect(roundTrip.peer.signing == result.peer.signing)
            #expect(roundTrip.peer.encryption == result.peer.encryption)
            accepted += 1
        } else {
            if name == "unknown_psk" {
                #expect(throws: RelayError.handshakeFailed) { try phone.read(second) }
            }
            #expect(throws: RelayError.confirmationFailed) { try computer.accept(confirmation, pending: pending, signedBy: e.signer()) }
            rejected += 1
        }
        #expect(throws: RelayError.confirmationFailed) { try computer.accept(confirmation, pending: pending, signedBy: e.signer()) }
    }
    #expect(accepted == 1 && rejected == 5)
    print("Swift R1 pairing: \(accepted) accepted, \(rejected) rejected")
}

@Test func activeVectors() throws {
    let fixture = try Fixture()
    let vector = fixture["active_ik"]
    let e = fixture["e"]
    let p = fixture["p"]
    let pair = try fixture.pair(for: fixture["pairing_cases"]["valid"])
    let start = try RelayHandshake(
        pair: pair, secret: p.bytes("static_seed"), role: .initiator(e.bytes("static_public")),
        psk: nil, ephemeral: vector.bytes("p_ephemeral_seed"))
    let reply = try RelayHandshake(
        pair: pair, secret: e.bytes("static_seed"), role: .responder,
        psk: nil, ephemeral: vector.bytes("e_ephemeral_seed"))
    let first = try start.write()
    #expect(try first == payload(vector.bytes("message_1"), from: pair.p, to: pair.e, kind: .handshake))
    try reply.read(first)
    let second = try reply.write()
    #expect(try second == payload(vector.bytes("message_2"), from: pair.e, to: pair.p, kind: .handshake))
    try start.read(second)
    let phone = try start.session(pinnedTo: e.bytes("static_public"))
    let computer = try reply.session(pinnedTo: p.bytes("static_public"))
    for (i, from, to, sender, receiver) in [(0, pair.p, pair.e, phone, computer), (1, pair.e, pair.p, computer, phone)] {
        let clear = vector.data(i).bytes("plaintext")
        let wire = try payload(vector.data(i).bytes("envelope"), from: from, to: to, kind: .data)
        #expect(try sender.seal(clear) == [wire])
        #expect(try receiver.open(wire) == clear)
    }
    let large = Data(repeating: 0xa5, count: 65_520)
    let chunks = try phone.seal(large)
    #expect(chunks.map(\.count) == [65_535, 17])
    #expect(try chunks.map { try computer.open($0) }.reduce(Data(), +) == large)
    #expect(try computer.open(phone.seal(Data())[0]).isEmpty)
    #expect(throws: RelayError.handshakeFailed) { try computer.open(chunks[0]) }
    #expect(throws: RelayError.handshakeFailed) { try computer.seal(Data()) }
    print("Swift R1 active IK: 2 exact ciphertexts, 2 chunks, replay rejected")
}

@Test func ordinaryHandshakeRejectsWrongPin() throws {
    let fixture = try Fixture()
    let e = fixture["e"]
    let p = fixture["p"]
    let pair = try fixture.pair(for: fixture["pairing_cases"]["valid"])
    let start = try RelayHandshake(pair: pair, secret: p.bytes("static_seed"), role: .initiator(e.bytes("static_public")))
    let another = try RelayHandshake(pair: pair, secret: p.bytes("static_seed"), role: .initiator(e.bytes("static_public")))
    let reply = try RelayHandshake(pair: pair, secret: e.bytes("static_seed"), role: .responder)
    let first = try start.write()
    #expect(try first != another.write())
    try reply.read(first)
    try start.read(reply.write())
    #expect(throws: RelayError.handshakeFailed) { try reply.session(pinnedTo: e.bytes("static_public")) }
    _ = try start.session(pinnedTo: e.bytes("static_public"))
    print("Swift SDK: fresh ephemerals, wrong pin rejected")
}

@Test func v1ProvisionalSession() throws {
    let fixture = try Fixture()
    let e = fixture["e"], p = fixture["p"]
    let pairing = fixture["pairing_cases"]["valid"]
    let pair = try fixture.pair(for: pairing)
    let v1 = try sessionVectors()
    let ePin = e.bytes("static_public"), pPin = p.bytes("static_public")
    func exchange(_ vector: Fixture, psk: Data, v1: Bool) throws -> (RelayHandshake, RelayHandshake, Data, Data) {
        let start = try RelayHandshake(pair: pair, secret: p.bytes("static_seed"), role: .initiator(ePin),
                                       psk: psk, ephemeral: vector.bytes("p_ephemeral_seed"), v1: v1)
        let reply = try RelayHandshake(pair: pair, secret: e.bytes("static_seed"), role: .responder,
                                       psk: psk, ephemeral: vector.bytes("e_ephemeral_seed"), v1: v1)
        let first = try start.write()
        try reply.read(first)
        return (start, reply, first, try reply.write())
    }

    let psk = fixture.bytes("pairing_psk"), pending = pairing.bytes("p_signature"), certificate = Data(repeating: 5, count: 3_534)
    let startPair = try PairingHandshake(pair: pair, secret: p.bytes("static_seed"), psk: psk, inviterKey: ePin,
                                         ephemeral: pairing.bytes("p_ephemeral_seed"))
    let replyPair = try PairingHandshake(answering: startPair.message, from: pPin, pair: pair, secret: e.bytes("static_seed"),
                                         psk: psk, ephemeral: pairing.bytes("e_ephemeral_seed"))
    #expect(try startPair.message == payload(pairing.bytes("message_1"), from: pair.p, to: pair.e, kind: .handshake))
    #expect(try replyPair.message == payload(pairing.bytes("message_2"), from: pair.e, to: pair.p, kind: .handshake))
    #expect(throws: RelayError.handshakeFailed) {
        try PairingHandshake(answering: startPair.message, from: ePin, pair: pair, secret: e.bytes("static_seed"), psk: psk)
    }
    let (message3, secret) = try #require(startPair.finish(replyPair.message, signedBy: p.signer()))
    #expect(secret == v1.bytes("pair_secret"))
    #expect(try replyPair.confirm(Data(count: 176), pending: pending, signedBy: e.signer(), certificate: certificate) == nil)
    let confirmed = try #require(replyPair.confirm(message3, pending: pending, signedBy: e.signer(), certificate: certificate))
    #expect(confirmed.pairSecret == secret)
    #expect(confirmed.record.prefix(160) == pair.credential + pair.e + pair.p + pending)
    #expect(startPair.open(Data(count: confirmed.message4.count)) == nil)
    #expect(startPair.open(confirmed.message4) == confirmed.record + certificate)

    let old = v1["old"]
    let (oldStart, oldReply, _, oldSecond) = try exchange(old, psk: secret, v1: true)
    try oldStart.read(oldSecond)
    let (_, oldHeartbeat) = try oldStart.startSession(pinnedTo: ePin, heartbeat: v1.bytes("heartbeat"))
    let oldLive = try oldReply.session(pinnedTo: pPin)
    #expect(try oldLive.openV1(oldHeartbeat) == v1.bytes("heartbeat"))

    let (start, reply, first, second) = try exchange(v1, psk: secret, v1: true)
    #expect(first == v1.bytes("message_1"))
    #expect(second == v1.bytes("message_2"))
    let provisional = try reply.session(pinnedTo: pPin)
    #expect(throws: RelayError.handshakeFailed) { try provisional.seal(Data("too early".utf8)) }
    #expect(try provisional.openV1(old.bytes("frame")) == nil)
    #expect(try oldLive.openV1(old.bytes("frame")) == old.bytes("clear"))
    #expect(try provisional.openV1(v1.bytes("forged_frame")) == nil)
    #expect(try oldLive.openV1(v1.bytes("forged_frame")) == nil)
    #expect(throws: RelayError.handshakeFailed) { try provisional.seal(Data("still provisional".utf8)) }
    #expect(try oldLive.seal(v1.bytes("heartbeat")).count == 1)
    let offer = try #require(provisional.seal(v1.bytes("heartbeat")).first)
    try start.read(second)
    let (live, heartbeat) = try start.startSession(pinnedTo: ePin, heartbeat: v1.bytes("heartbeat"))
    #expect(try live.openV1(offer) == v1.bytes("heartbeat"))
    #expect(heartbeat == v1.bytes("first_frame"))
    let data = Data([1] + Array(repeating: 0, count: 8)) + Data("hello E".utf8)
    let frame = try #require(live.seal(data).first)
    #expect(frame == v1.bytes("second_frame"))
    #expect(try provisional.openV1(frame) == data)
    #expect(try provisional.openV1(heartbeat) == v1.bytes("heartbeat"))
    #expect(try provisional.openV1(heartbeat) == nil)
    let wrong = try exchange(v1, psk: v1.bytes("wrong_pair_secret"), v1: true)
    #expect(wrong.2 == first)
    #expect(throws: RelayError.handshakeFailed) { try wrong.0.read(second) }
    #expect(try live.openV1(provisional.seal(data)[0]) == data)
    print("Swift v1: exact pair secret and session bytes, gated send, replay dropped, wrong PSK rejected, both sessions survive unauthenticated frames")
}

@Test func sessionFramesMatchTheA3Bytes() throws {
    let frames = try sessionVectors()["session_layer"]["frames"], heartbeat = frames.bytes("heartbeat")
    #expect(dataFrame(0x0102030405060708, decodeFixtureHex("00ff72656c6179")) == frames.bytes("data"))
    let fields = Heartbeat(nodeID: Data(heartbeat.dropFirst().prefix(32)), counter: 0x0102030405060708,
                           delivered: 0x1112131415161718, nodeListSequence: 4, offered: 9, current: 10)
    #expect(fields.frame == heartbeat)
    #expect(Heartbeat(heartbeat) == fields)
    #expect(closeFrame == frames.bytes("close"))
    #expect(earlyFrame == frames.bytes("early"))
    #expect(echoFrame(0x0102030405060708) == Data([5, 1, 2, 3, 4, 5, 6, 7, 8]))
}

@Test func sessionBothEndsDecideOnTheA3GenerationAndKeepTheirsOnlyToContinue() throws {
    let cases = try #require(sessionVectors().fields["generation_decisions"] as? [[String: String]])
    #expect(!cases.isEmpty)
    for vector in cases {
        let values = try ["e_offer", "p_offer", "generation"].map { try #require(UInt64(vector[$0]!, radix: 16)) }
        #expect(decideGeneration(values[0], values[1]) == values[2])
        #expect(decideGeneration(values[1], values[0]) == values[2])
        #expect((values[2] == values[0] && values[2] == values[1]) == (vector["action"] == "continue"))
    }
}

@Test func sessionMessagesAreChunkedLikeTheA3Vectors() throws {
    let chunking = try sessionVectors()["session_layer"]["chunking"], pattern = chunking.bytes("input_pattern")
    let cases = try #require(chunking.fields["cases"] as? [[String: Any]])
    #expect(!cases.isEmpty)
    for vector in cases {
        let length = vector["input_length"] as! Int, expected = (vector["frames"] as! [[String: Any]]).map { Fixture($0) }
        let message = Data((0..<length).map { pattern[$0 % pattern.count] })
        let frames = chunks(message).enumerated().map { dataFrame(UInt64($0), $1) }
        #expect(frames.map { Data($0.prefix(9)) } == expected.map { $0.bytes("header") })
        #expect(frames.map { Data(SHA256.hash(data: $0)) } == expected.map { $0.bytes("plaintext_sha256") })
        #expect(frames.map { $0.count + 24 } == expected.map { $0.fields["transport_payload_length"] as! Int })
    }
}

@Test func sessionResendsFollowTheVectors() throws {
    let vectors = try sessionVectors()["session_layer"]["acknowledgement"]
    #expect(acknowledgeAfter == .milliseconds(vectors.fields["acknowledge_after_ms"] as! Int))
    let waits = try #require(vectors.fields["resend_after"] as? [[String: Any]])
    let arrivals = try #require(vectors.fields["arrived_copy"] as? [[String: Any]])
    #expect(!waits.isEmpty && !arrivals.isEmpty)
    for vector in waits {
        let wait = resendAfter(trip: (vector["trip_ms"] as? Int).map { .milliseconds($0) },
                               waits: (vector["waits"] as! [[String: Int]]).map {
                                   Wait(time: .milliseconds($0["ms"]!), bytes: $0["frame_bytes"]!)
                               }, misses: vector["misses"] as! Int, bytes: vector["frame_bytes"] as! Int)
        #expect(wait == .milliseconds(vector["resend_after_ms"] as! Int))
    }
    for vector in arrivals {
        let copies = (vector["copies"] as! [[String: Any]]).map {
            Copy(nodeID: Data(($0["node"] as! String).utf8), counter: ($0["counter"] as! NSNumber).uint64Value, at: .now, resend: false)
        }
        let arrived = arrivedCopy(copies, through: Data((vector["node"] as! String).utf8), (vector["counter"] as! NSNumber).uint64Value)
        #expect(arrived?.counter == (vector["arrived"] as? Int).map { copies[$0].counter })
    }
}
