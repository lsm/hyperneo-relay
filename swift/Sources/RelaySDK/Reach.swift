import Foundation
import Network

private let handshakeTimeout = Duration.seconds(10)
private let responseTimeout = Duration.seconds(30)
private let maxSends = 3

/// How the SDK keeps time and reaches nodes and the core. Tests replace the clock. Apps use the default. A test relay on loopback can set
/// `nodeURL` and trust its own certificate with `init(trusting:)`; never do either in a release build.
public struct RelayDialing: Sendable {
    var clock: any Clock<Duration> = ContinuousClock()
    var now: @Sendable () -> ContinuousClock.Instant = { .now }
    public var nodeURL: @Sendable (RelayNode) -> URL? = { URL(string: "wss://\($0.host):\($0.port)/v1/connect") }
    var configureTLS: @Sendable (sec_protocol_options_t) -> Void = { _ in }

    public init() {}

    /// Also trusts throwaway PEM certificates; the host name check stays the system's.
    public init(trusting certificates: [String]) {
        self.init()
        let anchors = certificates.map { pem in
            let lines = pem.split(separator: "\n").filter { !$0.hasPrefix("-") }
            return SecCertificateCreateWithData(nil, Data(base64Encoded: lines.joined())! as CFData)!
        }
        configureTLS = { options in
            sec_protocol_options_set_verify_block(options, { _, trust, done in
                let trust = sec_trust_copy_ref(trust).takeRetainedValue()
                SecTrustSetAnchorCertificates(trust, anchors as CFArray)
                done(SecTrustEvaluateWithError(trust, nil))
            }, .global())
        }
    }
    /// Wraps each signed core operation's exchange, so tests can record them.
    var exchange: @Sendable (_ body: Data, _ send: @Sendable () async throws -> (status: Int, body: Data)) async throws
        -> (status: Int, body: Data) = { try await $1() }
}

/// Runs `operation`, calling `stop` at the deadline or on cancellation. `stop` must make the operation fail.
nonisolated(nonsending) func within<T>(
    _ limit: Duration, on clock: any Clock<Duration>, stop: @escaping @Sendable () -> Void,
    _ operation: nonisolated(nonsending) () async throws -> T
) async throws -> T {
    // Only the first to settle acts, so a returned connection is never one that `stop` has closed.
    let settled = Locked(false)
    let settle: @Sendable () -> Bool = {
        settled.withLock { done in
            defer { done = true }
            return !done
        }
    }
    let timer = Task {
        try await clock.sleep(for: limit)
        if settle() { stop() }
    }
    defer { timer.cancel() }
    let result = try await withTaskCancellationHandler(operation: operation, onCancel: { if settle() { stop() } })
    guard settle() else {
        try Task.checkCancellation()
        throw URLError(.timedOut)
    }
    return result
}

/// One serialized request to the core and the addresses that can carry it, in order.
struct CoreRequest: Sendable {
    let bytes: Data, host: String
    let routes: [(host: String, port: UInt16)]

    func send(_ dialing: RelayDialing) async throws -> (status: Int, body: Data) {
        var sends = 0
        for route in routes {
            try Task.checkCancellation()
            let connection = dial(route, dialing)
            defer { connection.cancel() }
            do {
                try await within(handshakeTimeout, on: dialing.clock, stop: connection.cancel) { try await ready(connection) }
                sends += 1
                return try await within(responseTimeout, on: dialing.clock, stop: connection.cancel) {
                    connection.send(content: bytes, completion: .contentProcessed { _ in })
                    var incoming = Incoming(connection: connection)
                    return try await incoming.response()
                }
            } catch {
                if sends == maxSends { break }
            }
        }
        try Task.checkCancellation()
        throw RelayError.coreUnreachable
    }

    private func dial(_ route: (host: String, port: UInt16), _ dialing: RelayDialing) -> NWConnection {
        let tls = NWProtocolTLS.Options()
        // The certificate is checked against this name, so only the core can complete the handshake.
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
        dialing.configureTLS(tls.securityProtocolOptions)
        return NWConnection(host: .init(route.host), port: .init(integerLiteral: route.port), using: .init(tls: tls))
    }

    private func ready(_ connection: NWConnection) async throws {
        let (states, state) = AsyncStream<NWConnection.State>.makeStream()
        connection.stateUpdateHandler = { state.yield($0) }
        connection.start(queue: .global())
        for await state in states {
            switch state {
            case .ready: return
            // A refused address waits for the network to change; another node is the better retry.
            case .waiting(let error), .failed(let error): throw error
            case .cancelled: throw CancellationError()
            default: break
            }
        }
        throw CancellationError()
    }
}

/// Reads one HTTP/1.1 response. A body needs a length or chunks, so a connection cut short cannot pass for a whole one.
private struct Incoming {
    let connection: NWConnection
    private var buffer = Data()

    init(connection: NWConnection) { self.connection = connection }

    mutating func response() async throws -> (status: Int, body: Data) {
        let start = try await line().split(separator: " ")
        guard start.count >= 2, start[0] == "HTTP/1.1", let status = Int(start[1]) else { throw RelayError.invalidMessage }
        var headers: [String: String] = [:]
        while case let field = try await line(), let colon = field.firstIndex(of: ":") {
            headers[field[..<colon].lowercased()] = field[field.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        if status == 204 || status == 304 { return (status, Data()) }
        if headers["transfer-encoding"]?.lowercased() == "chunked" {
            var body = Data()
            while case let size = try await length(line(), radix: 16), size > 0 {
                body += try await take(size)
                guard try await line().isEmpty else { throw RelayError.invalidMessage }
            }
            while try await !line().isEmpty {}
            return (status, body)
        }
        return (status, try await take(length(headers["content-length"] ?? "", radix: 10)))
    }

    private func length(_ text: String, radix: Int) throws -> Int {
        guard let length = Int(text, radix: radix), length >= 0 else { throw RelayError.invalidMessage }
        return length
    }

    private mutating func line() async throws -> String {
        while true {
            if let end = buffer.firstRange(of: Data("\r\n".utf8)) {
                let line = String(decoding: buffer[..<end.lowerBound], as: UTF8.self)
                buffer = Data(buffer[end.upperBound...])
                return line
            }
            try await fill()
        }
    }

    private mutating func take(_ count: Int) async throws -> Data {
        while buffer.count < count { try await fill() }
        defer { buffer = Data(buffer.dropFirst(count)) }
        return Data(buffer.prefix(count))
    }

    private mutating func fill() async throws {
        buffer += try await withCheckedThrowingContinuation { (result: CheckedContinuation<Data, Error>) in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, _, error in
                if let data, !data.isEmpty { result.resume(returning: data) }
                else { result.resume(throwing: error ?? NWError.posix(.ECONNRESET)) }
            }
        }
    }
}

extension RelayListStore {
    /// Sends one request to the core through the nodes, which pass its TLS through unopened.
    /// A node gets 10 seconds to complete the TLS handshake. After that the core has 30 seconds for
    /// a complete response; otherwise the same request goes through another node, three in all.
    /// Returns any complete response, whatever its status. Throws `RelayError.coreUnreachable`.
    public nonisolated(nonsending) func coreRequest(
        _ path: String, method: String = "GET", headers: [String: String] = [:], body: Data = Data()
    ) async throws -> (status: Int, body: Data) {
        try await coreRequest(path, method: method, headers: headers, body: body, dialing: RelayDialing())
    }

    nonisolated(nonsending) func coreRequest(
        _ path: String, method: String = "GET", headers: [String: String] = [:], body: Data = Data(), dialing: RelayDialing
    ) async throws -> (status: Int, body: Data) {
        try await request(path, method: method, headers: headers, body: body).send(dialing)
    }

    func request(_ path: String, method: String = "GET", headers: [String: String] = [:], body: Data = Data()) throws
        -> CoreRequest
    {
        guard let coreURL, let host = coreURL.host(), let port = UInt16(exactly: coreURL.port ?? 443) else { throw RelayError.coreUnreachable }
        let authority = coreURL.port.map { "\(host):\($0)" } ?? host
        let fields = ["\(method) \(path) HTTP/1.1", "Host: \(authority)", "Connection: close", "Content-Length: \(body.count)"]
            + headers.map { "\($0): \($1)" }
        guard !fields.joined().unicodeScalars.contains(where: { $0.value < 32 }) else { throw RelayError.invalidMessage }
        let dns = (host: host, port: port)
        let listed = (discoveryNodes?.nodes ?? []).shuffled().map { (host: $0.host, port: $0.port) }
        // DNS names healthy nodes, so it comes before a long list of stalled ones can use up the
        // caller's time. The nodes of an expired list may all be gone, so there it comes first.
        let beforeDNS = currentNodes == nil ? 0 : 3
        return CoreRequest(bytes: Data((fields.joined(separator: "\r\n") + "\r\n\r\n").utf8) + body, host: host,
                           routes: listed.prefix(beforeDNS) + [dns] + listed.dropFirst(beforeDNS))
    }
}
