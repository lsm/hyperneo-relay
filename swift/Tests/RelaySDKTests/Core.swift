import Foundation
import Testing
import RelaySDK

struct CoreVector: Sendable, CustomTestStringConvertible {
    let name: String
    let domain: String
    let signed: Data
    let now: Int64
    let expected: String
    var testDescription: String { name }
}

struct CoreVectors {
    let trusted: [Data]
    let vectors: [CoreVector]

    init() throws {
        let file = try #require(Bundle.module.url(forResource: "e2e-relay-v1-vectors", withExtension: "json", subdirectory: "Fixtures"))
        let json = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        trusted = (json["core_public_keys"] as! [String]).map(decodeFixtureHex)
        vectors = (json["vectors"] as! [[String: Any]]).map {
            let expected = $0["expected"] as! String
            return CoreVector(name: $0["name"] as! String, domain: $0["domain"] as! String,
                              signed: decodeFixtureHex($0["signed"] as! String), now: ($0["now"] as! NSNumber).int64Value,
                              expected: expected == "ok" ? $0["body"] as! String : expected.replacingOccurrences(of: " ", with: "_"))
        }
    }

    func named(_ name: String) -> CoreVector { vectors.first { $0.name == name }! }

    func outcome(_ vector: CoreVector, domain: String? = nil, trusted: [Data]? = nil) -> String {
        do {
            let body = try verifyCoreObject(domain: domain ?? vector.domain, signed: vector.signed, now: vector.now,
                                            trusted: trusted ?? self.trusted)
            return body.map { String(format: "%02x", $0) }.joined()
        } catch {
            return error.rawValue
        }
    }
}

// Body layout checks (endpoint ID derivation, node and revocation list fields) come with list storage.
let bodyChecks: Set = ["endpoint cert wrong ID", "node list zero core keys",
                       "node list missing core keys and link ports", "node list truncated core key",
                       "revocation list impossible count"]

@Test(arguments: try CoreVectors().vectors.filter { !bodyChecks.contains($0.name) })
func coreSignatureVector(_ vector: CoreVector) throws {
    #expect(try CoreVectors().outcome(vector) == vector.expected)
}

@Test func coreSignatureHybridNegatives() throws {
    let file = try CoreVectors()
    #expect(file.outcome(file.named("node list bad Ed25519")) == "bad_signature")
    #expect(file.outcome(file.named("node list wrong ML-DSA key")) == "bad_signature")
    #expect(file.outcome(file.named("node list Ed25519 over m")) == "bad_signature")
    #expect(file.outcome(file.named("endpoint cert unknown key")) == "unknown_key")
    #expect(file.outcome(file.named("node list Ed25519 only")) == "malformed")
}

@Test func embeddedCoreKeysDoNotTrustVectorKeys() throws {
    let file = try CoreVectors()
    #expect(file.outcome(file.named("node list"), trusted: embeddedCoreKeys) == "unknown_key")
}

@Test func coreSignatureDomainSwapFails() throws {
    let file = try CoreVectors()
    #expect(file.outcome(file.named("endpoint cert"), domain: "relay-v1/pending\0") == "bad_signature")
}
