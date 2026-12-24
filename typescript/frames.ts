const maxChunk = 65_502;

/** The value of a counter, stream sequence or generation that does not exist yet. */
export const none = 2n ** 64n - 1n;

/** Ends the session whose keys sealed it. */
export const closeFrame = Buffer.of(4);

/** Returns a heartbeat's counter at once through the node it came through, so that the peer can time the round trip. */
export function echoFrame(counter: bigint) {
  const frame = Buffer.alloc(9);
  frame[0] = 5;
  frame.writeBigUInt64BE(counter, 1);
  return frame;
}

/** Tells the peer that this end acknowledges data early, so that the peer may resend early. */
export const earlyFrame = Buffer.of(6);

export type Heartbeat = {
  nodeId: Uint8Array;
  /** Highest counter received through this node in the last 15 seconds. */
  counter: bigint;
  /** Highest contiguous stream sequence delivered. */
  delivered: bigint;
  nodeListSequence: bigint;
  offered: bigint;
  current: bigint;
};

/** Splits a message into the bodies of its data frames. An empty message is one empty frame. */
export function chunks(message: Uint8Array) {
  return Array.from({ length: Math.max(1, Math.ceil(message.length / maxChunk)) },
    (_, i) => message.subarray(i * maxChunk, (i + 1) * maxChunk));
}

export function dataFrame(sequence: bigint, body: Uint8Array) {
  const header = Buffer.of(1, 0, 0, 0, 0, 0, 0, 0, 0);
  header.writeBigUInt64BE(sequence, 1);
  return Buffer.concat([header, body]);
}

export function heartbeatFrame({ nodeId, counter, delivered, nodeListSequence, offered, current }: Heartbeat) {
  const frame = Buffer.alloc(73);
  frame[0] = 2;
  frame.set(nodeId, 1);
  [counter, delivered, nodeListSequence, offered, current].forEach((value, i) => frame.writeBigUInt64BE(value, 33 + i * 8));
  return frame;
}

export function readHeartbeat(frame: Buffer): Heartbeat {
  const [counter, delivered, nodeListSequence, offered, current] = [33, 41, 49, 57, 65].map(at => frame.readBigUInt64BE(at));
  return { nodeId: frame.subarray(1, 33), counter, delivered, nodeListSequence, offered, current };
}

/** The stream generation that two offers lead to. It equals both only when the stream continues. */
export function decideGeneration(own: bigint, peer: bigint) {
  if (own === peer && own !== none) return own;
  const offers = [own, peer].filter(offer => offer !== none);
  const next = offers.reduce((highest, offer) => offer > highest ? offer : highest, -1n) + 1n;
  // `none` is reserved, so after the last generation comes the lowest one that neither end offered.
  return next === none ? [0n, 1n, 2n].find(generation => !offers.includes(generation))! : next;
}
