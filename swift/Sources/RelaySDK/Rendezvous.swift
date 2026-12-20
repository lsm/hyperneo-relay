#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public enum RelayRendezvousError: Error {
    case invalidID
}

/// Rank node IDs from a verified relay v1 node list for this credential.
public func rendezvousOrder(credentialID: Data, nodeIDs: [Data]) throws -> [Data] {
    guard credentialID.count == 32, nodeIDs.allSatisfy({ $0.count == 32 }) else {
        throw RelayRendezvousError.invalidID
    }
    let prefix = Data("relay-v1/rendezvous\0".utf8) + credentialID
    let scored = nodeIDs.map { (id: $0, score: SHA256.hash(data: prefix + $0)) }
    return scored.sorted { $1.score.lexicographicallyPrecedes($0.score) }.map(\.id)
}
