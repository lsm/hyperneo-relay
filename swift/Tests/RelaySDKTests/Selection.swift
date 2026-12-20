import Foundation
import Testing
@testable import RelaySDK

private let credential = Data(repeating: 91, count: 32)
private let start = ContinuousClock.now

/// 32 nodes in rendezvous order for the credential.
private let nodes = try! rendezvousOrder(
    credentialID: credential, nodeIDs: (1...32).map { Data(repeating: $0, count: 32) }
).map { node($0, key: $0[0] + 32) }

private func node(_ id: Data, key: UInt8) -> RelayNode {
    RelayNode(id: id, signingKey: Data(repeating: key, count: 32), host: "", port: 443, linkPort: 444)
}

private func list(_ sequence: UInt64, _ members: some Sequence<RelayNode>) -> RelayNodeList {
    RelayNodeList(sequence: sequence, issuedAt: 0, notAfter: 0, nodes: Array(members), quotas: [], coreLinkKeys: [])
}

private func at(_ seconds: Double) -> ContinuousClock.Instant { start + .milliseconds(Int(seconds * 1_000)) }

private func route(_ node: RelayNode, _ evidence: (sent: Double, received: Double)...) -> RelayRoute {
    RelayRoute(nodeID: node.id, signingKey: node.signingKey,
               evidence: evidence.map { RelayAcknowledgement(sentAt: at($0.sent), receivedAt: at($0.received)) })
}

@Test func selectionS14KeepsALaterRouteThroughListChangesAndDialsTheNewFirstWindow() throws {
    var selection = RelayNodeSelection(credentialID: credential)
    let initial = list(1, nodes[3..<12])
    for (seconds, end) in [(0.0, 6), (10, 9), (20, 12)] {
        #expect(try selection.select(at: at(seconds), from: initial, routes: []).connect == Array(nodes[3..<end]))
    }

    let later = route(nodes[10], (20, 21))
    #expect(try selection.select(at: at(21), from: initial, routes: [later]).twoWayRoutes == [later])

    for first in [2, 1, 0] {
        let sequence = UInt64(4 - first)
        let selected = try selection.select(at: at(Double(20 + sequence)), from: list(sequence, nodes[first..<12]),
                                            routes: [later])
        #expect(selected.connect == Array(nodes[first..<first + 3]))
        #expect(selected.retainedRoutes == [later])
        #expect(selected.twoWayRoutes == [later])
    }

    let replaced = list(5, nodes[..<10] + [node(nodes[10].id, key: 200)])
    let changed = try selection.select(at: at(25), from: replaced, routes: [later])
    #expect(changed.retainedRoutes.isEmpty)
    #expect(changed.twoWayRoutes.isEmpty)
    #expect(changed.nextCheckAt == at(35))
}

/// The two ends rank independent sets of reachable nodes. The survivors first meet in window three.
private func reachable(_ offset: Int) -> [[RelayNode]] {
    [offset, 12 + offset].map { nodes[$0..<$0 + 8] + [nodes[31]] }
}

@Test func selectionS15BothEndsReachTheSurvivingNodeAfterTheirOnlyTwoWayRouteFails() throws {
    let failed = route(nodes[0], (0, 0))
    for members in reachable(1) {
        var selection = RelayNodeSelection(credentialID: credential)
        let initial = list(1, [nodes[0]] + members)
        #expect(try selection.select(at: at(0), from: initial, routes: [failed]).twoWayRoutes == [failed])
        #expect(try selection.select(at: at(1), from: initial, routes: []).nextCheckAt == at(11))
        #expect(try selection.select(at: at(11), from: initial, routes: []).connect == Array(initial.nodes[..<6]))

        let next = list(2, members)
        let refreshed = try selection.select(at: at(15), from: next, routes: [])
        #expect(refreshed.connect == Array(members[..<6]))
        #expect(refreshed.nextCheckAt == at(21))
        #expect(try selection.select(at: at(21), from: next, routes: []).connect == members)
        #expect(try selection.select(at: at(30), from: list(3, members.reversed()), routes: []).connect.count == 9)
    }
}

@Test func selectionS16BothEndsOpenWindowThreeAt20SecondsWithNewListsEveryFiveSeconds() throws {
    var ends = [RelayNodeSelection(credentialID: credential), RelayNodeSelection(credentialID: credential)]
    for offset in 0...4 {
        var opened: [[RelayNode]] = []
        for (end, members) in reachable(offset).enumerated() {
            let connect = try ends[end].select(at: at(Double(offset * 5)), from: list(UInt64(offset + 1), members),
                                               routes: []).connect
            #expect(connect == Array(members[..<((1 + offset / 2) * 3)]))
            opened.append(connect)
        }
        #expect(opened[0].filter(opened[1].contains) == (offset < 4 ? [] : [nodes[31]]))
    }
}

@Test func selectionS36ExpiresAnAcknowledgementFromItsSendTimeEvenIfHeartbeatsStillArrive() throws {
    var selection = RelayNodeSelection(credentialID: credential)
    let initial = list(1, nodes[3..<12]), oneWay = route(nodes[3], (0, 5), (0, 10), (0, 14))
    #expect(try selection.select(at: at(14.999), from: initial, routes: [oneWay]).twoWayRoutes == [oneWay])
    let expired = try selection.select(at: at(15), from: initial, routes: [oneWay])
    #expect(expired.twoWayRoutes.isEmpty)
    #expect(expired.retainedRoutes == [oneWay])
    #expect(expired.nextCheckAt == at(25))
    #expect(try selection.select(at: at(24.999), from: initial, routes: [oneWay]).connect == Array(nodes[4..<6]))
    #expect(try selection.select(at: at(25), from: initial, routes: [oneWay]).connect == Array(nodes[4..<9]))
}
