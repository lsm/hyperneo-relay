import Foundation

private let pollInterval = Duration.seconds(300)
private let checkInterval = Duration.seconds(60)
/// Time for three listed nodes and then DNS to use their full handshake and response limits.
private let pollTimeout = Duration.seconds(160)

/// Keeps a store's lists fresh while v1 nodes are connected, and closes the connections that its
/// current list no longer allows. The timers stop at the first check that finds no open connection.
actor ListRefresh {
    private struct Node {
        // The caller owns the connection, which closes when the caller drops it.
        weak var socket: RelaySocket?
        let id: Data, key: Data
    }

    private var nodes: [Node] = []
    private var timers: [Task<Void, Error>] = []
    private var lastCheck: Task<Void, Error>?
    private var coreOffline = false
    private var clock: any Clock<Duration> = ContinuousClock()

    func add(_ socket: RelaySocket, id: Data, key: Data, store: RelayListStore, dialing: RelayDialing) {
        nodes.append(Node(socket: socket, id: id, key: key))
        clock = dialing.clock
        if timers.isEmpty {
            coreOffline = false
            timers = [
                Task {
                    while true {
                        async let next: Void = dialing.clock.sleep(for: pollInterval)
                        await poll(store, dialing)
                        try await next
                    }
                },
                Task {
                    while true {
                        try await dialing.clock.sleep(for: checkInterval)
                        check(store)
                    }
                },
            ]
        } else if coreOffline, store.needsNodeRefresh {
            socket.askForLists()
        }
        // The list may have changed since the handshake read it.
        check(store)
    }

    private func poll(_ store: RelayListStore, _ dialing: RelayDialing) async {
        do {
            let request = try store.request("/v1/lists")
            let fetch = Task { try await request.lists(dialing) }
            try store.save(try await within(pollTimeout, on: dialing.clock, stop: fetch.cancel) { try await fetch.value })
            coreOffline = false
        } catch {
            coreOffline = true
        }
        if coreOffline, store.needsNodeRefresh { askNodes() }
    }

    /// Runs every 60 seconds and whenever the store adopts a node list.
    func check(_ store: RelayListStore) {
        nodes.removeAll { $0.socket?.isOpen != true }
        if nodes.isEmpty {
            timers.forEach { $0.cancel() }
            timers = []
        }
        if nodes.isEmpty || store.currentNodes != nil {
            lastCheck?.cancel()
            lastCheck = nil
        }
        guard !nodes.isEmpty else { return }
        if let list = store.currentNodes {
            // Routes and pending pairing live on the connection and end with it.
            for node in nodes where list.signingKey(of: node.id) != node.key { node.socket?.close() }
        } else if lastCheck == nil {
            // One last request, answered no later than 60 seconds after the list stopped being acceptable.
            askNodes()
            let grace = Duration.seconds(max(0, min(10, 60 + store.secondsUntilNodeExpiry)))
            lastCheck = Task { [clock] in
                try await clock.sleep(for: grace)
                lastCheck = nil
                guard store.currentNodes == nil else { return check(store) }
                for node in nodes { node.socket?.close() }
            }
        }
    }

    private func askNodes() { for node in nodes { node.socket?.askForLists() } }
}
