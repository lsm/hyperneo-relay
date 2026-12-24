/** How long an end may hold back the acknowledgement of data it delivered, in milliseconds. */
export const acknowledgeAfter = 20;
/** The longest wait before a resend, and the only one for a peer that acknowledges just with its regular heartbeats. */
export const resendAtMostAfter = 5_000;
const resendAtLeastAfter = 200;

/** One sealed copy of a data frame, as it left through one node. */
export type Copy = { node: string; counter: bigint; at: number; resend: boolean };
/** How long an acknowledgement took to cover new frames, and the size of the first of them. */
export type Wait = { ms: number; bytes: number };
/** Frames up to this size upload about as fast as the ones that time the round trip. */
const smallFrame = 1_000;

/**
 * How long acknowledgements may make no progress before the oldest frame is sent again: three times the longest of
 * the node's round trip and the last waits for progress, doubled for each resend since the last progress.
 * The waits cover a slow upload, where each chunk takes longer than the round trip of a small frame. So a larger
 * frame waits the full time until one at least half its size was timed.
 */
export function resendAfter({ trip, waits, misses, bytes }: { trip: number; waits: readonly Wait[]; misses: number; bytes: number }) {
  if (bytes > smallFrame && !waits.some(wait => 2 * wait.bytes >= bytes)) return resendAtMostAfter;
  return Math.min(resendAtMostAfter, Math.max(resendAtLeastAfter, 3 * Math.max(trip, ...waits.map(({ ms }) => ms))) * 2 ** misses);
}

/**
 * The copy that an acknowledgement answers. A node keeps the order, and an early acknowledgement returns through the
 * node that brought the data, so it is the last copy sent there up to the acknowledged counter.
 */
export function arrivedCopy(copies: readonly Copy[], node: string, counter: bigint) {
  return copies.findLast(copy => copy.node === node && copy.counter <= counter);
}
