import Foundation

private let maxChunk = 65_502

/// The value of a counter, stream sequence or generation that does not exist yet.
let none = UInt64.max

/// Ends the session whose keys sealed it.
let closeFrame = Data([4])

private func bigEndian(_ value: UInt64) -> Data { withUnsafeBytes(of: value.bigEndian) { Data($0) } }

func uint64(_ body: Data, at offset: Int) -> UInt64 { UInt64(bitPattern: int64(body, at: offset)) }

/// Splits a message into the bodies of its data frames. An empty message is one empty frame.
func chunks(_ message: Data) -> [Data] {
    message.isEmpty ? [message] : stride(from: 0, to: message.count, by: maxChunk).map {
        Data(message.dropFirst($0).prefix(maxChunk))
    }
}

func dataFrame(_ sequence: UInt64, _ body: Data) -> Data { Data([1]) + bigEndian(sequence) + body }

/// Returns a heartbeat's counter at once through the node it came through, so that the peer can time the round trip.
func echoFrame(_ counter: UInt64) -> Data { Data([5]) + bigEndian(counter) }

/// Tells the peer that this end acknowledges data early, so that the peer may resend early.
let earlyFrame = Data([6])

struct Heartbeat: Equatable {
    let nodeID: Data
    /// Highest counter received through this node in the last 15 seconds.
    let counter: UInt64
    /// Highest contiguous stream sequence delivered.
    let delivered: UInt64
    let nodeListSequence: UInt64, offered: UInt64, current: UInt64

    var frame: Data {
        [counter, delivered, nodeListSequence, offered, current].reduce(Data([2]) + nodeID) { $0 + bigEndian($1) }
    }
}

extension Heartbeat {
    init?(_ frame: Data) {
        guard frame.count == 73, frame.first == 2 else { return nil }
        self.init(nodeID: Data(frame.dropFirst().prefix(32)), counter: uint64(frame, at: 33), delivered: uint64(frame, at: 41),
                  nodeListSequence: uint64(frame, at: 49), offered: uint64(frame, at: 57), current: uint64(frame, at: 65))
    }
}

/// The stream generation that two offers lead to. It equals both only when the stream continues.
func decideGeneration(_ own: UInt64, _ peer: UInt64) -> UInt64 {
    if own == peer, own != none { return own }
    let offers = [own, peer].filter { $0 != none }, next = offers.max().map { $0 + 1 } ?? 0
    // `none` is reserved, so after the last generation comes the lowest one that neither end offered.
    return next == none ? (0...2).first { !offers.contains($0) }! : next
}
