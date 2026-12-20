import CryptoKit
import Foundation
import Testing
@testable import RelaySDK

@Test func coreRequestSignatureMatchesSharedVector() throws {
    let file = try #require(Bundle.module.url(forResource: "e2e-relay-v1-vectors", withExtension: "json", subdirectory: "Fixtures"))
    let vectors = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
    let request = Fixture(vectors)["routing"]["request"]
    let input = coreRequestInput(request.fields["path"] as! String, body: request.bytes("body"), at: request.fields["time"] as! Int64)
    #expect(input == request.bytes("transcript"))
    let key = try Curve25519.Signing.PublicKey(rawRepresentation: request.bytes("signing_public_key"))
    #expect(key.isValidSignature(request.bytes("signature"), for: input))
}
