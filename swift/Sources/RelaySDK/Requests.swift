import CryptoKit
import Foundation

private let retryAfter = Duration.seconds(5)
private let pairsPath = "/v1/pairs"

/// The v0 proofs that redeem a join credential.
public struct RelayRedemption: Sendable {
    let fields: [String: String]

    public init(credentialID: Data, r: Data, signingPublicKey: Data, encryptionPublicKey: Data,
                keyBindingSignature: Data, pSignature: Data) {
        fields = ["credential_id": credentialID, "r": r, "signing_public_key": signingPublicKey,
                  "encryption_public_key": encryptionPublicKey, "key_binding_signature": keyBindingSignature,
                  "p_signature": pSignature].mapValues(hexadecimal)
    }
}

/// CryptoKit signs the same input differently each time, so retries need the saved signature.
private struct PairReport: Codable {
    let record: String, at: Int64, signature: String
}

private struct Reply: Decodable {
    let type: String?, code: String?, record: String?

    init?(_ body: Data) {
        guard let reply = try? JSONDecoder().decode(Reply.self, from: body) else { return nil }
        self = reply
    }
}

private func now() -> Int64 { Int64(Date().timeIntervalSince1970) }

/// The bytes an endpoint signs for one `POST` to the core.
func coreRequestInput(_ path: String, body: Data, at time: Int64) -> Data {
    Data("relay-v1/request\0POST\0\(path)\0".utf8) + withUnsafeBytes(of: time.bigEndian) { Data($0) } + SHA256.hash(data: body)
}

/// One logical request. Every `send` repeats the same body, time and signature,
/// so call it again after a lost reply. Prepare a new operation to act again.
public final class RelayCoreOperation {
    private let client: RelayCoreClient
    private let path: String, body: Data, signs: Bool
    private var signed: (at: Int64, headers: [String: String])?
    /// When the first `send` went out. A redemption's times P's pending windows, across retries.
    public private(set) var firstSentAt: ContinuousClock.Instant?

    fileprivate init(_ client: RelayCoreClient, _ path: String, _ body: Data, signs: Bool = true) {
        self.client = client
        self.path = path
        self.body = body
        self.signs = signs
    }

    /// Returns any complete response, whatever its status. Throws `RelayError.coreUnreachable`.
    public nonisolated(nonsending) func send() async throws -> (status: Int, body: Data) {
        while signs, signed == nil {
            signed = try client.claimSignature(path, body)
            if signed == nil {
                let elapsed = Date().timeIntervalSince1970.truncatingRemainder(dividingBy: 1)
                try await client.dialing.clock.sleep(for: .seconds(1 - elapsed))
            }
        }
        if firstSentAt == nil { firstSentAt = client.dialing.now() }
        while true {
            let request = try client.store.request(path, method: "POST", headers: signed?.headers ?? [:], body: body)
            let response = try await client.dialing.exchange(body) { [dialing = client.dialing] in try await request.send(dialing) }
            guard let signed, response.status == 409, Reply(response.body)?.code == "request_in_progress",
                  client.store.now() <= signed.at + coreClockSkew else { return response }
            try await client.dialing.clock.sleep(for: retryAfter)
        }
    }
}

/// Endpoint-scoped core operations. Give each endpoint one client and one state directory.
public final class RelayCoreClient {
    fileprivate let store: RelayListStore
    private let key: Curve25519.Signing.PrivateKey
    private let endpoint: Data
    private let directory: URL
    /// The current second and the inputs already signed in it.
    private var claimed: (at: Int64, inputs: Set<Data>) = (-1, [])
    public var dialing = RelayDialing()

    public init(store: RelayListStore, signedBy key: Curve25519.Signing.PrivateKey, directory: URL) {
        self.store = store
        self.key = key
        endpoint = endpointID(key.publicKey)
        self.directory = directory.appending(path: hexadecimal(endpoint)).appending(path: "pair-reports")
    }

    public func renewCertificate() -> RelayCoreOperation { .init(self, "/v1/certificates", Data()) }

    public func issueJoinCredential(redemptionHash: Data) throws -> RelayCoreOperation {
        try .init(self, "/v1/join-credentials", JSONEncoder().encode(["redemption_hash": hexadecimal(redemptionHash)]))
    }

    /// Sent without endpoint headers, since it registers this endpoint for the first time.
    public func redeemJoinCredential(_ proof: RelayRedemption) throws -> RelayCoreOperation {
        try .init(self, "/v1/join-credentials/redeem", JSONEncoder().encode(proof.fields), signs: false)
    }

    public func revoke(endpointID: Data) throws -> RelayCoreOperation {
        try .init(self, "/v1/revocations", JSONEncoder().encode(["endpoint_id": hexadecimal(endpointID)]))
    }

    /// Asks for the last certificate of the peer in each of up to 32 pairs. A certificate, or `null`, says
    /// nothing about whether the peer is online.
    public func peerCertificates(credentialIDs: [Data]) throws -> RelayCoreOperation {
        try .init(self, "/v1/peer-certificates", JSONEncoder().encode(["credential_ids": credentialIDs.map(hexadecimal)]))
    }

    /// Takes the binary push body from the protocol's Push section.
    public func push(_ wireBody: Data) -> RelayCoreOperation { .init(self, "/v1/push", wireBody) }

    /// Each call prepares a fresh drain. Send the operation again to recover a lost reply.
    public func takeNotifications() -> RelayCoreOperation {
        .init(self, "/v1/notifications/take", Data((0..<16).map { _ in UInt8.random(in: .min ... .max) }))
    }

    public func registerAPNSToken(credentialID: Data, token: Data) throws -> RelayCoreOperation {
        try .init(self, "/v1/apns-tokens", JSONEncoder().encode(
            ["credential_id": hexadecimal(credentialID), "token": hexadecimal(token)]))
    }

    /// Saves the active record before its first send and returns once the core acknowledges it.
    /// A definitive rejection clears it and throws `RelayError.rejected` with the core's code.
    public nonisolated(nonsending) func reportPair(_ record: Data) async throws {
        guard record.count == 224, record.dropFirst(32).prefix(32) == endpoint else { throw RelayError.invalidMessage }
        let name = hexadecimal(Data(SHA256.hash(data: record))) + ".json"
        let report = try load(name) ?? saveSigned(name, record: hexadecimal(record), at: now())
        var rejection: String?
        try await deliver([name: report]) { rejection = $1 }
        if let rejection { throw RelayError.rejected(rejection) }
    }

    /// Call on startup, in a task kept for the endpoint's lifetime, to resume unacknowledged reports.
    /// Returns once the core has answered them all. Calls `rejected` with each record the core
    /// definitively rejects and its code; the others continue.
    public nonisolated(nonsending) func resumePairReports(rejected: (_ record: Data, _ code: String) -> Void) async throws {
        guard FileManager.default.fileExists(atPath: directory.path) else { return }
        var reports: [String: PairReport] = [:]
        for name in try FileManager.default.contentsOfDirectory(atPath: directory.path) where name.hasSuffix(".json") {
            reports[name] = try load(name)
        }
        try await deliver(reports, rejected: rejected)
    }

    private nonisolated(nonsending) func deliver(_ saved: [String: PairReport], rejected: (Data, String) -> Void) async throws {
        enum Event { case due(String), answered(String, (status: Int, body: Data)?) }
        var reports = saved, stale: Set<String> = []
        // The requests run side by side; only this task signs and updates the files.
        try await withThrowingTaskGroup(of: Event.self) { group in
            func send(_ name: String) throws {
                guard var report = reports[name] else { return }
                let at = now()
                if at > report.at + coreClockSkew || (stale.contains(name) && at != report.at) {
                    report = try saveSigned(name, record: report.record, at: at)
                    reports[name] = report
                }
                let request = try store.request(pairsPath, method: "POST", headers: headers(at: report.at, report.signature),
                                                body: pairBody(report.record))
                group.addTask { [dialing] in
                    do { return .answered(name, try await request.send(dialing)) }
                    catch RelayError.coreUnreachable { return .answered(name, nil) }
                }
            }
            for name in reports.keys { try send(name) }
            while let event = try await group.next() {
                switch event {
                case .due(let name): try send(name)
                case .answered(let name, let response):
                    guard let report = reports[name] else { continue }
                    let reply = response.flatMap { Reply($0.body) }
                    switch (response?.status, reply?.code) {
                    case (200, _) where reply?.type == "pair_active" && reply?.record == report.record:
                        try clear(name)
                        continue
                    case (403, let code?) where ["revoked", "pair_not_allowed", "invalid_pair_signature"].contains(code):
                        try clear(name)
                        rejected(try bytes(hexadecimal: report.record), code)
                        continue
                    case (401, "stale_request"): stale.insert(name)
                    default: stale.remove(name)
                    }
                    group.addTask { [dialing] in
                        try await dialing.clock.sleep(for: retryAfter)
                        return .due(name)
                    }
                }
            }
        }
    }

    /// Returns nil when this input was already signed in the current second.
    fileprivate func claimSignature(_ path: String, _ body: Data) throws -> (at: Int64, headers: [String: String])? {
        let at = store.now()
        if claimed.at != at { claimed = (at, []) }
        guard claimed.inputs.insert(coreRequestInput(path, body: body, at: at)).inserted else { return nil }
        return (at, headers(at: at, try sign(path, body, at: at)))
    }

    private func sign(_ path: String, _ body: Data, at: Int64) throws -> String {
        hexadecimal(try key.signature(for: coreRequestInput(path, body: body, at: at)))
    }

    private func headers(at: Int64, _ signature: String) -> [String: String] {
        ["Relay-Endpoint": hexadecimal(endpoint), "Relay-Time": String(at), "Relay-Signature": signature]
    }

    private func pairBody(_ record: String) throws -> Data { try JSONEncoder().encode(["record": record]) }

    private func load(_ name: String) throws -> PairReport? {
        try readFile(name, in: directory).map { try JSONDecoder().decode(PairReport.self, from: $0) }
    }

    private func saveSigned(_ name: String, record: String, at: Int64) throws -> PairReport {
        let report = PairReport(record: record, at: at, signature: try sign(pairsPath, pairBody(record), at: at))
        try saveFile(name, JSONEncoder().encode(report), in: directory)
        return report
    }

    /// Another call reporting the same record may already have cleared it.
    private func clear(_ name: String) throws {
        do { try FileManager.default.removeItem(at: directory.appending(path: name)) }
        catch CocoaError.fileNoSuchFile {}
    }
}
