// One end of a pair on the Swift SDK. It takes the same input as end.ts, which describes it.
import CryptoKit
import Foundation
import RelaySDK

struct Command: Decodable { let op: String, count: Int?, bytes: Int?, window: Int? }
struct Echo: Encodable { let trips: [Double], acknowledged: [Double] }
struct Bulk: Encodable { let stalls: Int, stalledMs: Double }
struct Received: Encodable { let received: Int, sha256: String }

let chunkSize = 65_498
let ping = Data([1]), pong = Data([2])

func milliseconds(since start: ContinuousClock.Instant) -> Double { (ContinuousClock.now - start) / .milliseconds(1) }

func bytes(_ hex: String) -> Data {
    let ascii = Array(hex.utf8)
    return Data(stride(from: 0, to: ascii.count, by: 2).map { UInt8(String(decoding: ascii[$0...($0 + 1)], as: UTF8.self), radix: 16)! })
}

func answer(_ message: some Encodable) throws {
    FileHandle.standardOutput.write(try JSONEncoder().encode(message) + Data("\n".utf8))
}

actor End {
    private var session: RelayPairSession!
    private var returned: CheckedContinuation<Void, Never>?
    private var arrived = 0, digest = SHA256(), waiting: (bytes: Int, done: CheckedContinuation<Void, Never>)?
    private var outstanding = 0, released: CheckedContinuation<Void, Never>?, failure: (any Error)?

    func start(_ fixture: [String: Data], _ routes: RelayRoutes) async throws {
        let (chunks, deliver) = AsyncStream<Data>.makeStream()
        session = try await RelayPairSession(
            routes: routes, record: fixture["record"]!, peerCertificate: fixture["peer_certificate"]!, savePeerCertificate: { _ in },
            secret: fixture["static_seed"]!, pinnedTo: fixture["peer_static"]!, pairSecret: fixture["pair_secret"]!,
            onData: { deliver.yield($0) })
        Task { for await chunk in chunks { await take(chunk) } }
    }

    func close() async { await session.close() }

    private func take(_ chunk: Data) async {
        if chunk == ping { return await session.submit(pong) }
        if chunk == pong {
            returned?.resume()
            returned = nil
            return
        }
        arrived += chunk.count - 4
        digest.update(data: chunk)
        if let waiting, arrived >= waiting.bytes {
            self.waiting = nil
            waiting.done.resume()
        }
    }

    func echo(_ count: Int) async throws -> Echo {
        var trips: [Double] = [], acknowledged: [Double] = []
        for _ in 0..<count {
            let start = ContinuousClock.now, session = session!
            let sent = Task { try await session.send(ping) }
            await withCheckedContinuation { returned = $0 }
            trips.append(milliseconds(since: start))
            try await sent.value
            acknowledged.append(milliseconds(since: start))
        }
        return Echo(trips: trips, acknowledged: acknowledged)
    }

    private func settled(_ size: Int, _ result: Result<Void, any Error>) {
        outstanding -= size
        if case .failure(let error) = result { failure = error }
        released?.resume()
        released = nil
    }

    private func wait(for limit: Int) async {
        while outstanding > limit { await withCheckedContinuation { released = $0 } }
    }

    func bulk(_ total: Int, window: Int) async throws -> Bulk {
        var stalls = 0, stalledMs = 0.0
        for (index, offset) in stride(from: 0, to: total, by: chunkSize).enumerated() {
            if outstanding > window {
                let start = ContinuousClock.now
                stalls += 1
                await wait(for: window)
                stalledMs += milliseconds(since: start)
            }
            let size = min(chunkSize, total - offset)
            outstanding += size
            let number = withUnsafeBytes(of: UInt32(index).bigEndian) { Data($0) }
            await session.submit(number + Data(repeating: UInt8(truncatingIfNeeded: index), count: size)) { result in
                Task { await self.settled(size, result) }
            }
        }
        await wait(for: 0)
        if let failure { throw failure }
        return Bulk(stalls: stalls, stalledMs: stalledMs)
    }

    func receive(_ count: Int) async -> Received {
        if arrived < count { await withCheckedContinuation { waiting = (count, $0) } }
        let result = Received(received: arrived, sha256: digest.finalize().map { String(format: "%02x", $0) }.joined())
        (arrived, digest) = (0, SHA256())
        return result
    }
}

nonisolated func run() async throws {
    var lines = FileHandle.standardInput.bytes.lines.makeAsyncIterator()
    let fixture = try JSONDecoder().decode([String: String].self, from: Data(try await lines.next()!.utf8)).mapValues(bytes)
    let directory = URL(filePath: CommandLine.arguments[1], directoryHint: .isDirectory)
    let store = try RelayListStore(directory: directory, trusted: [fixture["core_key"]!], snapshot: fixture["node_list"]!)
    _ = try store.updateRevocations(fixture["revocations"]!)
    var dialing = RelayDialing()
    let path = String(decoding: fixture["path"]!, as: UTF8.self)
    dialing.nodeURL = { URL(string: "ws://127.0.0.1:\($0.port)\(path)") }
    let routes = RelayRoutes(store: store, certificate: fixture["certificate"]!,
                             signedBy: try Curve25519.Signing.PrivateKey(rawRepresentation: fixture["signing_seed"]!),
                             dialing: dialing) { _, _ in }
    let end = End()
    try await end.start(fixture, routes)
    while let line = try await lines.next() {
        let command = try JSONDecoder().decode(Command.self, from: Data(line.utf8))
        if command.op == "network" {
            await routes.networkReturned()
            continue
        }
        Task {
            do {
                switch command.op {
                case "echo": try answer(await end.echo(command.count!))
                case "bulk": try answer(await end.bulk(command.bytes!, window: command.window!))
                default: try answer(await end.receive(command.bytes!))
                }
            } catch { fatalError("\(error)") }
        }
    }
    await end.close()
    await routes.close()
}

try await run()
