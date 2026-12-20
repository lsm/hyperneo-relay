import { createHash } from "node:crypto";

const domain = "relay-v1/rendezvous\0";

/** Rank node IDs from a verified relay v1 node list for this credential. */
export function rendezvousOrder(credentialID: Uint8Array, nodeIDs: readonly Uint8Array[]): Uint8Array[] {
  if (credentialID.length !== 32 || nodeIDs.some(id => id.length !== 32)) {
    throw new RangeError("Relay credential and node IDs must be 32 bytes");
  }
  const scored = nodeIDs.map(id => ({
    id,
    score: createHash("sha256").update(domain).update(credentialID).update(id).digest(),
  }));
  return scored.sort((a, b) => Buffer.compare(b.score, a.score)).map(({ id }) => id);
}
