#if os(macOS)
import CryptoKit
import Foundation
import Network
import Security
import Synchronization
import Testing
@testable import RelaySDK

/// A clock that moves only when the test fires the SDK's next timer. Sockets keep running in real time.
final class TestClock: Clock, Sendable {
    typealias Instant = ContinuousClock.Instant
    typealias Duration = Swift.Duration
    private struct State {
        var now: Instant
        var sleepers: [UUID: (deadline: Instant, wake: CheckedContinuation<Void, Error>)] = [:]
    }
    private let start = ContinuousClock.now
    private let state: Mutex<State>
    let minimumResolution = Duration.zero
    var now: Instant { state.withLock { $0.now } }
    var elapsed: Duration { start.duration(to: now) }

    init() { state = Mutex(State(now: start)) }

    func sleep(until deadline: Instant, tolerance: Duration?) async throws {
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (wake: CheckedContinuation<Void, Error>) in
                state.withLock {
                    if Task.isCancelled { wake.resume(throwing: CancellationError()) }
                    else if deadline <= $0.now { wake.resume() }
                    else { $0.sleepers[id] = (deadline, wake) }
                }
            }
        } onCancel: {
            state.withLock { $0.sleepers.removeValue(forKey: id) }?.wake.resume(throwing: CancellationError())
        }
    }

    /// Waits until the SDK's earliest timer is due at `seconds`, then moves the clock there.
    func fire(at seconds: Int) async throws {
        let target = start + .seconds(seconds)
        while state.withLock({ $0.sleepers.values.map(\.deadline).min() }) != target {
            try await Task.sleep(for: .milliseconds(5))
        }
        advance(to: target)
    }

    /// Moves the clock whether or not a timer is due then.
    func advance(by duration: Duration) { advance(to: now + duration) }

    private func advance(to target: Instant) {
        state.withLock { state in
            state.now = target
            for (id, sleeper) in state.sleepers where sleeper.deadline <= target {
                state.sleepers[id] = nil
                sleeper.wake.resume()
            }
        }
    }
}

/// A clock whose sleep has already ended when the caller cancels it, so the timer still wakes when released.
private final class LateClock: Clock, Sendable {
    private let asleep = AsyncStream<Void>.makeStream(), due = AsyncStream<Void>.makeStream()
    let minimumResolution = Duration.zero
    var now: ContinuousClock.Instant { .now }

    func sleep(until deadline: ContinuousClock.Instant, tolerance: Duration?) async throws {
        asleep.continuation.yield()
        // An unstructured task, so cancelling the sleeper does not end the wait.
        await Task { for await _ in due.stream { break } }.value
    }

    func timerStarted() async { for await _ in asleep.stream { break } }
    func release() { due.continuation.yield() }
}

@Test(.timeLimit(.minutes(1))) func recoverDeadlineLeavesAReturnedConnectionOpen() async throws {
    let clock = LateClock(), stops = Mutex(0)
    let result = try await within(.seconds(10), on: clock, stop: { stops.withLock { $0 += 1 } }) {
        await clock.timerStarted()
        return "connected"
    }
    #expect(result == "connected")
    clock.release()
    try await Task.sleep(for: .milliseconds(200))
    #expect(stops.withLock { $0 } == 0)
}

@Test(.timeLimit(.minutes(1))) func recoverDeadlineNeverReturnsAClosedConnection() async throws {
    let clock = LateClock(), stopped = AsyncStream<Void>.makeStream()
    await #expect(throws: URLError(.timedOut)) {
        try await within(.seconds(10), on: clock, stop: { stopped.continuation.yield() }) {
            await clock.timerStarted()
            clock.release()
            for await _ in stopped.stream { break }
            return "connected"
        }
    }
}

extension RelayDialing {
    /// Also trusts throwaway PEM certificates; the host name check stays the system's.
    init(trusting certificates: [String]) {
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
}

func integer(_ value: some FixedWidthInteger) -> Data { withUnsafeBytes(of: value.bigEndian) { Data($0) } }

/// Signs node lists that name this file's own node on 127.0.0.1.
struct TestLists {
    let core: TestCoreKey, node = Curve25519.Signing.PrivateKey(), now = Int64(Date().timeIntervalSince1970)
    var nodeID: Data { endpointID(node.publicKey) }

    init() throws { core = try TestCoreKey() }

    func signed(_ ports: [UInt16], age: Int64 = 0) throws -> Data {
        let host = Data("127.0.0.1".utf8), issuedAt = now - age
        var body = integer(UInt64(1)) + integer(issuedAt) + integer(issuedAt + 3_600) + integer(UInt16(ports.count))
        for port in ports {
            body += nodeID + node.publicKey.rawRepresentation + integer(UInt8(host.count)) + host
            body += integer(port) + integer(UInt16(9))
        }
        body += [0, 1] + Data(repeating: 1, count: 32)
        return try core.sign(body, domain: "relay-v1/node-list\0")
    }

    /// Proves the node's identity to a client's `hello`.
    func challenge(to hello: [String: Any], revocationSequence: Int = 0) throws -> String {
        let challenge = Data(repeating: 5, count: 32), nonce = decodeFixtureHex(hello["nonce"] as! String)
        let proof = try node.signature(for: Data("relay-v1/node\0".utf8) + nonce + challenge)
        return """
            {"type":"challenge","challenge":"\(hexadecimal(challenge))","node_id":"\(hexadecimal(nodeID))",\
            "node_signature":"\(hexadecimal(proof))","node_list_seq":1,"node_list_issued_at":\(now),\
            "revocation_seq":\(revocationSequence)}
            """
    }
}

@Test func coreRequestRefusesUnsafeInput() async throws {
    let directory = temporaryDirectory()
    #expect(throws: RelayError.invalidMessage) {
        try RelayListStore(directory: directory, coreURL: URL(string: "http://localhost"))
    }
    let store = try RelayListStore(directory: directory, coreURL: URL(string: "https://localhost:1"))
    await #expect(throws: RelayError.invalidMessage) {
        try await store.coreRequest("/v1/lists", headers: ["Relay-Signature": "a\r\nHost: b"])
    }
}
#endif
