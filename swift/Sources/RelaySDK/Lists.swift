import CryptoKit
import Foundation
import Synchronization

public struct RelayNode: Equatable, Sendable {
    public let id: Data, signingKey: Data, host: String, port: UInt16, linkPort: UInt16
}

public struct RelayQuota: Equatable, Sendable {
    public let quotaClass: UInt8, maxConnections: UInt32
}

public struct RelayNodeList: Equatable, Sendable {
    public let sequence: UInt64, issuedAt: Int64, notAfter: Int64
    public let nodes: [RelayNode], quotas: [RelayQuota], coreLinkKeys: [Data]

    func signingKey(of id: Data) -> Data? { nodes.first { $0.id == id }?.signingKey }
}

public struct RelayRevocationList: Equatable, Sendable {
    public let sequence: UInt64, issuedAt: Int64
    public let endpointIDs: [Data], credentialIDs: [Data], accountTags: [Data]
}

private let nodeDomain = "relay-v1/node-list\0"
private let revocationDomain = "relay-v1/revocations\0"
/// A release embeds a signed node-list snapshot here alongside its trusted core keys.
public let embeddedNodeList = Data()

private protocol Versioned { var sequence: UInt64 { get }; var issuedAt: Int64 { get } }
extension RelayNodeList: Versioned {}
extension RelayRevocationList: Versioned {}

/// Higher sequence wins; at equal sequence the later issue time wins.
private func newer(_ candidate: some Versioned, than current: (some Versioned)?) -> Bool {
    current.map { (candidate.sequence, candidate.issuedAt) > ($0.sequence, $0.issuedAt) } ?? true
}

private struct Reader {
    let bytes: [UInt8]
    var offset = 0

    mutating func take(_ length: Int) throws(RelayCoreError) -> [UInt8] {
        guard length <= bytes.count - offset else { throw .malformed }
        defer { offset += length }
        return Array(bytes[offset..<offset + length])
    }

    mutating func uint(_ length: Int) throws(RelayCoreError) -> UInt64 {
        try take(length).reduce(0) { $0 << 8 | UInt64($1) }
    }

    mutating func id() throws(RelayCoreError) -> Data { Data(try take(32)) }

    func done() throws(RelayCoreError) { guard offset == bytes.count else { throw .malformed } }
}

private func alphanumeric(_ byte: UInt8?) -> Bool {
    guard let byte else { return false }
    return (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) || (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte)
        || (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte)
}

/// Same rule as the TypeScript SDK: labels of 1-63 letters, digits or inner hyphens, an optional final dot.
private func validHost(_ host: [UInt8]) -> Bool {
    let name = host.last == UInt8(ascii: ".") ? host.dropLast() : host[...]
    return name.count <= 253 && name.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false).allSatisfy {
        $0.count <= 63 && alphanumeric($0.first) && alphanumeric($0.last)
            && $0.allSatisfy { alphanumeric($0) || $0 == UInt8(ascii: "-") }
    }
}

private func decodeNodes(_ body: Data) throws(RelayCoreError) -> RelayNodeList {
    var read = Reader(bytes: Array(body))
    let sequence = try read.uint(8), issuedAt = Int64(bitPattern: try read.uint(8))
    let notAfter = Int64(bitPattern: try read.uint(8))
    var nodes: [RelayNode] = [], quotas: [RelayQuota] = [], coreLinkKeys: [Data] = []
    for _ in 0..<(try read.uint(2)) {
        let id = try read.id(), signingKey = try read.id(), host = try read.take(Int(try read.uint(1)))
        let port = UInt16(try read.uint(2)), linkPort = UInt16(try read.uint(2))
        guard validHost(host), linkPort != 0, linkPort != port else { throw .malformed }
        nodes.append(RelayNode(id: id, signingKey: signingKey, host: String(decoding: host, as: UTF8.self),
                               port: port, linkPort: linkPort))
    }
    for _ in 0..<(try read.uint(1)) {
        quotas.append(RelayQuota(quotaClass: UInt8(try read.uint(1)), maxConnections: UInt32(try read.uint(4))))
    }
    let keyCount = try read.uint(1)
    guard (1...2).contains(keyCount) else { throw .malformed }
    for _ in 0..<keyCount { coreLinkKeys.append(try read.id()) }
    try read.done()
    return RelayNodeList(sequence: sequence, issuedAt: issuedAt, notAfter: notAfter, nodes: nodes, quotas: quotas,
                         coreLinkKeys: coreLinkKeys)
}

private func decodeRevocations(_ body: Data) throws(RelayCoreError) -> RelayRevocationList {
    var read = Reader(bytes: Array(body))
    let sequence = try read.uint(8), issuedAt = Int64(bitPattern: try read.uint(8))
    func ids() throws(RelayCoreError) -> [Data] {
        let count = Int(try read.uint(4)), fields = try read.take(count * 32)
        return stride(from: 0, to: fields.count, by: 32).map { Data(fields[$0..<$0 + 32]) }
    }
    let endpointIDs = try ids(), credentialIDs = try ids(), accountTags = try ids()
    try read.done()
    return RelayRevocationList(sequence: sequence, issuedAt: issuedAt, endpointIDs: endpointIDs,
                               credentialIDs: credentialIDs, accountTags: accountTags)
}

typealias SignedLists = (nodes: Data?, revocations: Data?)

/// What a client needs from its store to check a node's challenge and trade lists with it.
struct HeldLists: Sendable {
    let nodes: RelayNodeList?, revocationSequence: UInt64, signed: SignedLists
    var version: (UInt64, Int64) { (nodes?.sequence ?? 0, nodes?.issuedAt ?? 0) }
}

/// Owns the signed-list cache in a caller-supplied, single-writer directory.
public final class RelayListStore: Sendable {
    /// The pairing's core, reached through listed nodes or DNS.
    public let coreURL: URL?
    private let directory: URL
    private let trusted: [Data]
    /// The store's clock in Unix seconds.
    let now: @Sendable () -> Int64
    private struct Saved {
        var nodes: (wire: Data, body: Data, list: RelayNodeList)?
        var revocations: (wire: Data, list: RelayRevocationList)?
    }
    private let saved = Mutex(Saved())
    let refresh = ListRefresh()
    /// Called after the store adopts a node list.
    let watchers = Mutex<[ObjectIdentifier: @Sendable () async -> Void]>([:])

    public init(directory: URL, coreURL: URL? = nil, trusted: [Data] = embeddedCoreKeys, snapshot: Data = embeddedNodeList,
                now: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970.rounded(.up)) }) throws {
        guard coreURL == nil || coreURL?.scheme == "https" else { throw RelayError.invalidMessage }
        self.coreURL = coreURL
        self.directory = directory
        self.trusted = trusted
        self.now = now
        let embedded = try? verifyNodes(snapshot, allowExpired: true)
        let stored = try readFile("nodes", in: directory).flatMap { try? verifyNodes($0, allowExpired: true) }
        let nodes = stored.flatMap { newer($0.list, than: embedded?.list) ? $0 : nil } ?? embedded
        let revocations = try readFile("revocations", in: directory).flatMap { try? verifyRevocations($0) }
        saved.withLock { $0 = Saved(nodes: nodes, revocations: revocations) }
    }

    /// The stored node list if it is still valid now.
    public var currentNodes: RelayNodeList? { current(saved.withLock { $0.nodes })?.list }

    private func current(_ nodes: (wire: Data, body: Data, list: RelayNodeList)?)
        -> (wire: Data, body: Data, list: RelayNodeList)?
    {
        guard let nodes, (try? coreValidity(domain: nodeDomain, body: nodes.body, now: now())) == .some(nil) else {
            return nil
        }
        return nodes
    }

    /// The seconds until the node list is past its clock skew allowance, negative once it is.
    var secondsUntilNodeExpiry: Int64 { (discoveryNodes?.notAfter ?? 0) + coreClockSkew - now() }

    /// An unexpired list with less than an hour left.
    var needsNodeRefresh: Bool { currentNodes.map { $0.notAfter - now() < 3_600 } ?? false }

    /// May be expired. Use only to find nodes and verify their challenges before fetching current lists.
    public var discoveryNodes: RelayNodeList? { saved.withLock { $0.nodes?.list } }

    /// Verifies and saves a node list; returns whether it replaced an older one.
    public func updateNodes(_ signed: Data) throws -> Bool {
        let checked = try verifyNodes(signed, allowExpired: false)
        let adopted = try saved.withLock { saved in
            guard newer(checked.list, than: saved.nodes?.list) else { return false }
            try saveFile("nodes", signed, in: directory)
            saved.nodes = checked
            return true
        }
        if adopted {
            Task {
                await refresh.check(self)
                for watcher in watchers.withLock({ Array($0.values) }) { await watcher() }
            }
        }
        return adopted
    }

    /// Verifies and saves a revocation list; returns whether it replaced an older one.
    public func updateRevocations(_ signed: Data) throws -> Bool {
        let checked = try verifyRevocations(signed)
        return try saved.withLock { saved in
            guard newer(checked.list, than: saved.revocations?.list) else { return false }
            try saveFile("revocations", signed, in: directory)
            saved.revocations = checked
            return true
        }
    }

    func save(_ lists: SignedLists) throws {
        if let nodes = lists.nodes { _ = try updateNodes(nodes) }
        if let revocations = lists.revocations { _ = try updateRevocations(revocations) }
    }

    /// Its signed lists answer `get_lists`. An expired node list is left out of them, since peers reject it.
    var held: HeldLists {
        let lists = saved.withLock { $0 }
        return HeldLists(nodes: lists.nodes?.list, revocationSequence: lists.revocations?.list.sequence ?? 0,
                         signed: (current(lists.nodes)?.wire, lists.revocations?.wire))
    }

    /// Returns the certificate's body once its core signatures, validity and endpoint ID are verified.
    func verifyCertificate(_ certificate: Data) throws(RelayCoreError) -> Data {
        let body = try verifyCoreObject(domain: "relay-v1/endpoint-cert\0", signed: certificate, now: now(), trusted: trusted)
        guard SHA256.hash(data: body.dropFirst(32).prefix(32)) == body.prefix(32) else { throw .identity }
        return body
    }

    /// Returns a pending pair ticket's body once its core signatures and validity are verified.
    func verifyTicket(_ ticket: Data) throws(RelayCoreError) -> Data {
        try verifyCoreObject(domain: "relay-v1/pending\0", signed: ticket, now: now(), trusted: trusted)
    }

    /// Returns the revocations that can be used with a verified endpoint certificate.
    public func revocations(for certificate: Data) throws(RelayCoreError) -> RelayRevocationList {
        let floor = UInt64(bitPattern: int64(try verifyCertificate(certificate), at: 145))
        guard let list = saved.withLock({ $0.revocations?.list }), list.sequence >= floor else { throw .listsRequired }
        return list
    }

    private func verifyNodes(_ signed: Data, allowExpired: Bool) throws(RelayCoreError)
        -> (wire: Data, body: Data, list: RelayNodeList)
    {
        let body = try openCoreObject(domain: nodeDomain, signed: signed, trusted: trusted)
        if let invalid = try coreValidity(domain: nodeDomain, body: body, now: now()),
           !(allowExpired && invalid == .expired) { throw invalid }
        return (signed, body, try decodeNodes(body))
    }

    private func verifyRevocations(_ signed: Data) throws(RelayCoreError) -> (wire: Data, list: RelayRevocationList) {
        (signed, try decodeRevocations(openCoreObject(domain: revocationDomain, signed: signed, trusted: trusted)))
    }
}

func readFile(_ name: String, in directory: URL) throws -> Data? {
    do { return try Data(contentsOf: directory.appending(path: name)) }
    catch CocoaError.fileReadNoSuchFile { return nil }
}

/// Replaces the file atomically, creating the directory for this user only.
func saveFile(_ name: String, _ contents: Data, in directory: URL) throws {
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o700])
    try contents.write(to: directory.appending(path: name), options: .atomic)
}
