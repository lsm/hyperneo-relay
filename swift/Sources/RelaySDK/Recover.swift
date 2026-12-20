import Foundation

private let coreFallbackAfter = Duration.seconds(30)
private let retryAfter = Duration.seconds(10)

private struct CoreLists: Decodable {
    let node_list: String, revocation_list: String

    func signed() throws -> SignedLists {
        (try bytes(hexadecimal: node_list), try bytes(hexadecimal: revocation_list))
    }
}

extension CoreRequest {
    /// Sends a `GET /v1/lists` and returns the core's signed lists.
    func lists(_ dialing: RelayDialing) async throws -> SignedLists {
        let (status, body) = try await send(dialing)
        guard status == 200 else { throw RelayCoreError.listsRequired }
        return try JSONDecoder().decode(CoreLists.self, from: body).signed()
    }
}

extension RelayListStore {
    /// Returns once the store holds an unexpired node list. A client that starts without one asks its
    /// saved or embedded nodes in random order, 10 seconds each. After 30 seconds it also asks the core.
    /// Both continue until either supplies a valid list or the calling task is cancelled.
    public nonisolated(nonsending) func recoverLists() async throws { try await recoverLists(dialing: RelayDialing()) }

    nonisolated(nonsending) func recoverLists(dialing: RelayDialing) async throws {
        try Task.checkCancellation()
        guard currentNodes == nil else { return }
        enum Source { case node, core }
        // The requests run side by side; only this task reads and updates the store.
        try await withThrowingTaskGroup(of: (Source, SignedLists?).self) { group in
            var untried: [RelayNode] = []
            func askNode(after delay: Duration) {
                if untried.isEmpty { untried = discoveryNodes?.nodes.shuffled() ?? [] }
                let url = untried.popLast().flatMap(dialing.nodeURL), held = held
                group.addTask {
                    try await dialing.clock.sleep(for: delay)
                    guard let url else { return (.node, nil) }
                    return (.node, try? await RelaySocket.fetchLists(from: url, held: held, clock: dialing.clock))
                }
            }
            func askCore(after delay: Duration) throws {
                let request = try request("/v1/lists")
                group.addTask {
                    try await dialing.clock.sleep(for: delay)
                    return (.core, try? await request.lists(dialing))
                }
            }
            askNode(after: .zero)
            if coreURL != nil { try askCore(after: coreFallbackAfter) }
            while let (source, lists) = try await group.next() {
                if let lists { try? save(lists) }
                if currentNodes != nil { break }
                switch source {
                case .node: askNode(after: untried.isEmpty ? retryAfter : .zero)
                case .core: try askCore(after: retryAfter)
                }
            }
            group.cancelAll()
        }
    }
}
