import CryptoKit
import Foundation

/// Trusted core public keys, each `ed25519_public (32) || mldsa_public (1952)`.
/// Pin new keys before the core signs with them.
public let embeddedCoreKeys: [Data] = [productionCoreKey]

public enum RelayCoreError: String, Error {
    case malformed
    case unknownKey = "unknown_key"
    case badSignature = "bad_signature"
    case notYetValid = "not_yet_valid"
    case expired
    /// The endpoint ID is not derived from the certificate's signing key.
    case identity
    /// The stored revocation list is older than the certificate's revocation floor.
    case listsRequired = "lists_required"
    /// The system cannot verify ML-DSA-65 signatures (before iOS 26 and macOS 26).
    case unsupportedSystem = "unsupported_system"
}

let coreClockSkew: Int64 = 300
private let maxWindow: Int64 = 86_400
private let trailer = 8 + 64 + 3309

/// Returns the body once both signature halves verify under the trusted key named by the key ID.
func openCoreObject(domain: String, signed: Data, trusted: [Data]) throws(RelayCoreError) -> Data {
    do { return try open(domain: domain, signed: signed, trusted: trusted) }
    catch let error as RelayCoreError { throw error }
    catch { throw .malformed }
}

private func open(domain: String, signed: Data, trusted: [Data]) throws -> Data {
    let signed = Data(signed)
    guard signed.count >= trailer else { throw RelayCoreError.malformed }
    let body = signed.prefix(signed.count - trailer)
    let id = signed.dropFirst(body.count).prefix(8)
    guard let key = trusted.first(where: { SHA256.hash(data: $0).prefix(8).elementsEqual(id) }) else {
        throw RelayCoreError.unknownKey
    }
    guard key.count == 32 + 1952 else { throw RelayCoreError.malformed }
    // ML-DSA-65 needs iOS 26 or macOS 26. Earlier systems cannot verify core objects, so they refuse them.
    guard #available(iOS 26, macOS 26, *) else { throw RelayCoreError.unsupportedSystem }
    let ed25519 = try Curve25519.Signing.PublicKey(rawRepresentation: key.prefix(32))
    let mldsa = try MLDSA65.PublicKey(rawRepresentation: key.dropFirst(32))
    let message = Data(domain.utf8) + body
    // Ed25519 signs a fixed 93-byte input so a key service can sign lists of any size.
    let digest = Data("relay-v1/core-ed25519-sha512\0".utf8) + SHA512.hash(data: message)
    guard ed25519.isValidSignature(signed.dropFirst(body.count + 8).prefix(64), for: digest),
          mldsa.isValidSignature(signed.dropFirst(body.count + 72), for: message) else {
        throw RelayCoreError.badSignature
    }
    return Data(body)
}

// Byte offsets of the validity fields that precede any variable-length part of each body.
private let windows: [String: (size: Int?, from: Int?, to: Int)] = [
    "relay-v1/endpoint-cert\0": (153, 129, 137),
    "relay-v1/pending\0": (168, nil, 160),
    "relay-v1/node-list\0": (nil, 8, 16),
]

func int64(_ body: Data, at offset: Int) -> Int64 {
    Int64(bitPattern: body.dropFirst(offset).prefix(8).reduce(0) { $0 << 8 | UInt64($1) })
}

/// Returns `notYetValid` or `expired` when the body is outside its validity at `now`, nil when inside.
func coreValidity(domain: String, body: Data, now: Int64) throws(RelayCoreError) -> RelayCoreError? {
    guard let window = windows[domain] else { return nil }
    guard body.count >= window.to + 8, window.size.map({ body.count == $0 }) ?? true else { throw .malformed }
    let notBefore = window.from.map { int64(body, at: $0) } ?? 0
    let notAfter = int64(body, at: window.to)
    guard notBefore >= 0, notAfter >= notBefore, window.from == nil || notAfter - notBefore <= maxWindow else {
        throw .malformed
    }
    guard now >= notBefore - coreClockSkew else { return .notYetValid }
    guard now - coreClockSkew <= notAfter else { return .expired }  // notAfter + coreClockSkew could overflow
    return nil
}

/// Verifies a core-signed v1 object and its validity at `now` (Unix seconds),
/// allowing 300 seconds of clock skew. Revocation lists have no validity period.
public func verifyCoreObject(domain: String, signed: Data, now: Int64,
                             trusted: [Data] = embeddedCoreKeys) throws(RelayCoreError) -> Data {
    let body = try openCoreObject(domain: domain, signed: signed, trusted: trusted)
    if let invalid = try coreValidity(domain: domain, body: body, now: now) { throw invalid }
    return body
}
