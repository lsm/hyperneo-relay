import Foundation

let windowSize = 3
private let widenAfter = Duration.seconds(10)
private let evidenceLifetime = Duration.seconds(15)

/// A peer heartbeat, received at `receivedAt`, acknowledging a send at `sentAt`.
public struct RelayAcknowledgement: Equatable, Sendable {
    public let sentAt: ContinuousClock.Instant, receivedAt: ContinuousClock.Instant

    public init(sentAt: ContinuousClock.Instant, receivedAt: ContinuousClock.Instant) {
        (self.sentAt, self.receivedAt) = (sentAt, receivedAt)
    }
}

/// An active route for a pair, with the node key its connection proved.
public struct RelayRoute: Equatable, Sendable {
    public let nodeID: Data, signingKey: Data
    public var evidence: [RelayAcknowledgement]

    public init(nodeID: Data, signingKey: Data, evidence: [RelayAcknowledgement] = []) {
        (self.nodeID, self.signingKey, self.evidence) = (nodeID, signingKey, evidence)
    }

    func twoWayUntil(_ now: ContinuousClock.Instant) -> ContinuousClock.Instant? {
        // The acknowledged send ages out before (or at) the heartbeat that acknowledges it.
        let until = evidence.filter { $0.sentAt <= $0.receivedAt && $0.receivedAt <= now }
            .map { $0.sentAt + evidenceLifetime }.max()
        return until.flatMap { $0 > now ? $0 : nil }
    }
}

/// Tracks the rendezvous windows for one active pair.
public struct RelayNodeSelection: Sendable {
    public struct Result: Equatable, Sendable {
        /// Nodes in the open windows that have no route yet.
        public let connect: [RelayNode]
        /// Routes whose node is still listed with the same key.
        public let retainedRoutes: [RelayRoute]
        /// Retained routes with fresh two-way evidence.
        public let twoWayRoutes: [RelayRoute]
        /// When to select again if nothing else changes.
        public let nextCheckAt: ContinuousClock.Instant?
    }

    private let credentialID: Data
    private var sequence: UInt64?
    private var windows = 1
    private var widenAt: ContinuousClock.Instant?
    private var lastTwoWayUntil: ContinuousClock.Instant?

    public init(credentialID: Data) { self.credentialID = credentialID }

    /// Call on a list, route or evidence change, and at `nextCheckAt`. Pass the current verified list and
    /// only the pair's active routes. Evidence must be from a heartbeat authenticated under the current
    /// session acknowledging an actual send on the same route.
    public mutating func select(at now: ContinuousClock.Instant, from list: RelayNodeList, routes: [RelayRoute])
        throws -> Result
    {
        let order = try rendezvousOrder(credentialID: credentialID, nodeIDs: list.nodes.map(\.id))
        // The core never signs a duplicate ID. First wins here, as in `RelayNodeList.signingKey(of:)`, whose key
        // the route's connection proved.
        let listed = Dictionary(list.nodes.map { ($0.id, $0) }) { first, _ in first }
        let retained = routes.filter { listed[$0.nodeID]?.signingKey == $0.signingKey }
        let twoWay = retained.compactMap { route in route.twoWayUntil(now).map { (route: route, until: $0) } }

        var nextCheckAt = twoWay.map(\.until).min()
        if let lastUntil = twoWay.map(\.until).max() {
            if let sequence, list.sequence > sequence { windows = 1 }
            lastTwoWayUntil = lastUntil
            widenAt = nil
        } else {
            // A late check still measures the outage from the end of the last evidence.
            var deadline = widenAt ?? min(now, lastTwoWayUntil ?? now) + widenAfter
            lastTwoWayUntil = nil
            if windows * windowSize < listed.count, now >= deadline {
                windows += 1
                deadline = now + widenAfter
            }
            widenAt = deadline
            if windows * windowSize < listed.count { nextCheckAt = deadline }
        }
        sequence = list.sequence

        let routed = Set(retained.map(\.nodeID))
        let connect = order.prefix(windows * windowSize).filter { !routed.contains($0) }.compactMap { listed[$0] }
        return Result(connect: connect, retainedRoutes: retained, twoWayRoutes: twoWay.map(\.route),
                      nextCheckAt: nextCheckAt)
    }
}
