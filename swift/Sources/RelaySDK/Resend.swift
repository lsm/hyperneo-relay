import Foundation

/// How long an end may hold back the acknowledgement of data it delivered.
let acknowledgeAfter = Duration.milliseconds(20)
/// The longest wait before a resend, and the only one for a peer that acknowledges just with its regular heartbeats.
let resendAtMostAfter = Duration.seconds(5)
private let resendAtLeastAfter = Duration.milliseconds(200)

/// One sealed copy of a data frame, as it left through one node.
struct Copy {
    let nodeID: Data, counter: UInt64, at: ContinuousClock.Instant, resend: Bool
}

/// How long acknowledgements may make no progress before the oldest frame is sent again: three times the longest
/// of the node's round trip and the last waits for progress, doubled for each resend since the last progress.
/// The waits cover a slow upload, where each chunk takes longer than the round trip of a small frame.
func resendAfter(trip: Duration?, waits: [Duration], misses: Int) -> Duration {
    guard let trip, misses < 10 else { return resendAtMostAfter }
    return min(resendAtMostAfter, max(resendAtLeastAfter, waits.reduce(trip, max) * 3) * (1 << misses))
}

/// The copy that an acknowledgement answers. A node keeps the order, and an early acknowledgement returns through
/// the node that brought the data, so it is the last copy sent there up to the acknowledged counter.
func arrivedCopy(_ copies: [Copy], through nodeID: Data, _ counter: UInt64) -> Copy? {
    copies.last { $0.nodeID == nodeID && $0.counter <= counter }
}
