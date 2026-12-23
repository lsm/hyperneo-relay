import CryptoKit
import Foundation
import Synchronization
import Testing
import RelaySDK

func temporaryDirectory() -> URL {
    // Foundation ignores TMPDIR on macOS; CI sets it to keep test data off the system disk.
    URL(filePath: ProcessInfo.processInfo.environment["TMPDIR"] ?? NSTemporaryDirectory(), directoryHint: .isDirectory)
        .appending(path: "relay-lists-\(UUID().uuidString)")
}

/// A throwaway hybrid core key for signing edited vector bodies.
struct TestCoreKey {
    private let ed = Curve25519.Signing.PrivateKey(), pq: MLDSA65.PrivateKey
    let publicKey: Data

    init() throws {
        pq = try MLDSA65.PrivateKey()
        publicKey = ed.publicKey.rawRepresentation + pq.publicKey.rawRepresentation
    }

    func sign(_ body: Data, domain: String) throws -> Data {
        let message = Data(domain.utf8) + body
        let digest = Data("relay-v1/core-ed25519-sha512\0".utf8) + SHA512.hash(data: message)
        let keyID = Data(SHA256.hash(data: publicKey).prefix(8))
        return body + keyID + (try ed.signature(for: digest)) + (try pq.signature(for: message))
    }
}

@Test func listStoreRestoresSignedListsAndIgnoresOlderVersions() throws {
    let file = try CoreVectors()
    let signed = { (name: String) in file.named(name).signed }
    let snapshot = signed("node list"), certificate = signed("endpoint cert")
    let directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let now = Atomic<Int64>(1_800_000_300)
    let open = { try RelayListStore(directory: directory, trusted: file.trusted, snapshot: snapshot, now: { now.load(ordering: .relaxed) }) }

    let store = try open()
    #expect(store.currentNodes?.sequence == 7)
    #expect(store.currentNodes?.issuedAt == 1_800_000_000)
    #expect(store.discoveryNodes?.nodes.first?.host.isEmpty == false)
    #expect(throws: RelayCoreError.listsRequired) { try store.revocations(for: certificate) }
    #expect(try store.updateNodes(signed("node list refreshed")))
    #expect(try store.updateNodes(snapshot) == false)
    #expect(throws: RelayCoreError.badSignature) { try store.updateNodes(signed("node list bad Ed25519")) }
    #expect(throws: RelayCoreError.malformed) { try store.updateNodes(signed("node list zero core keys")) }

    #expect(try store.updateRevocations(signed("revocation list")))
    #expect(try store.updateRevocations(signed("revocation list refreshed")))
    #expect(try store.updateRevocations(signed("revocation list")) == false)
    #expect(throws: RelayCoreError.malformed) { try store.updateRevocations(signed("revocation list impossible count")) }

    let restarted = try open()
    #expect(restarted.currentNodes?.issuedAt == 1_800_000_300)
    #expect(try restarted.revocations(for: certificate).issuedAt == 1_800_000_030)
    now.store(1_900_000_000, ordering: .relaxed)
    let expired = try open()
    #expect(expired.currentNodes == nil)
    #expect(expired.discoveryNodes?.issuedAt == 1_800_000_300)
    #expect(throws: RelayCoreError.expired) { try expired.updateNodes(snapshot) }

    try signed("node list wrong ML-DSA key").write(to: directory.appending(path: "nodes"))
    #expect(try open().discoveryNodes?.issuedAt == 1_800_000_000)
    #expect(try RelayListStore(directory: directory, trusted: []).discoveryNodes == nil)
}

@Test func listStorePrefersHigherSequencesAndEnforcesRevocationFloor() throws {
    let file = try CoreVectors()
    let core = try TestCoreKey()
    func withSequence(_ name: String, _ sequence: UInt64, host: [UInt8]? = nil) throws -> Data {
        let vector = file.named(name)
        var body = decodeFixtureHex(vector.expected)
        body.replaceSubrange(0..<8, with: withUnsafeBytes(of: sequence.bigEndian) { Data($0) })
        // The first node's host length follows sequence, issued at, not after, count, ID and key.
        let length = 8 + 8 + 8 + 2 + 32 + 32
        if let host { body.replaceSubrange(length...length + Int(body[length]), with: [UInt8(host.count)] + host) }
        return try core.sign(body, domain: vector.domain)
    }
    let certificate = file.named("endpoint cert").signed
    let directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }

    let store = try RelayListStore(directory: directory, trusted: file.trusted + [core.publicKey],
                                   snapshot: file.named("node list").signed, now: { 1_800_000_300 })
    #expect(try store.updateNodes(withSequence("node list refreshed", 6)) == false)
    #expect(try store.updateNodes(file.named("node list refreshed").signed))
    #expect(try store.updateNodes(withSequence("node list", 8)))
    #expect(store.currentNodes?.sequence == 8)
    #expect(store.currentNodes?.issuedAt == 1_800_000_000)
    for host in [Array("-a.example".utf8), [0x0d, 0x61], [0x11], [], Array(".".utf8)] {
        #expect(throws: RelayCoreError.malformed) { try store.updateNodes(withSequence("node list", 9, host: host)) }
    }
    #expect(try store.updateNodes(withSequence("node list", 9, host: Array("a-1.example.".utf8))))

    #expect(try store.updateRevocations(withSequence("revocation list refreshed", 6)))
    #expect(throws: RelayCoreError.listsRequired) { try store.revocations(for: certificate) }
    #expect(try store.updateRevocations(file.named("revocation list").signed))
    #expect(try store.revocations(for: certificate).sequence == 7)
}
