import { rendezvousOrder } from "./rendezvous.ts";

export const windowSize = 3;
const widenAfter = 10_000;
const evidenceLifetime = 15_000;

type RelayNode = { id: Uint8Array; signingKey: Uint8Array };
export type Acknowledgement = { sentAt: number; receivedAt: number };
type RelayRoute = RelayNode & { evidence?: readonly Acknowledgement[] };

function idKey(id: Uint8Array) {
  return Buffer.from(id).toString("hex");
}

export function twoWayUntil(route: Pick<RelayRoute, "evidence">, now: number) {
  let until = -Infinity;
  for (const { sentAt, receivedAt } of route.evidence ?? []) {
    if (sentAt <= receivedAt && receivedAt <= now) {
      // The acknowledged send ages out before (or at) the heartbeat that acknowledges it.
      until = Math.max(until, sentAt + evidenceLifetime);
    }
  }
  return until;
}

/** Tracks the rendezvous windows for one active pair. */
export class RelayNodeSelection {
  readonly #credentialId: Uint8Array;
  #sequence?: bigint;
  #windows = 1;
  #widenAt?: number;
  #lastTwoWayUntil?: number;

  constructor(credentialId: Uint8Array) {
    this.#credentialId = Uint8Array.from(credentialId);
  }

  /**
   * Call on a list, route or evidence change, and at nextCheckAt. Pass the current
   * verified list and only the pair's active routes. Evidence must be from a
   * heartbeat authenticated under the current session acknowledging an actual
   * send on the same route. Times are milliseconds on the same monotonic clock.
   */
  select<Node extends RelayNode, Route extends RelayRoute>(
    now: number, list: { sequence: bigint; nodes: readonly Node[] }, activeRoutes: readonly Route[],
  ) {
    const listed = new Map(list.nodes.map(node => [idKey(node.id), node]));
    const retainedRoutes = activeRoutes.filter(route => {
      const node = listed.get(idKey(route.id));
      return node && Buffer.from(node.signingKey).equals(route.signingKey);
    });

    const twoWayRoutes: Route[] = [];
    let firstExpiry = Infinity;
    let lastExpiry = -Infinity;
    for (const route of retainedRoutes) {
      const until = twoWayUntil(route, now);
      if (until <= now) continue;
      twoWayRoutes.push(route);
      firstExpiry = Math.min(firstExpiry, until);
      lastExpiry = Math.max(lastExpiry, until);
    }

    let nextCheckAt: number | undefined;
    if (twoWayRoutes.length) {
      if (this.#sequence !== undefined && list.sequence > this.#sequence) this.#windows = 1;
      this.#lastTwoWayUntil = lastExpiry;
      this.#widenAt = undefined;
      nextCheckAt = firstExpiry;
    } else {
      // A late check still measures the outage from the end of the last evidence.
      const outageSince = Math.min(now, this.#lastTwoWayUntil ?? now);
      this.#widenAt ??= outageSince + widenAfter;
      this.#lastTwoWayUntil = undefined;
      if (this.#windows * windowSize < listed.size) {
        if (now >= this.#widenAt) {
          this.#windows++;
          this.#widenAt = now + widenAfter;
        }
        if (this.#windows * windowSize < listed.size) nextCheckAt = this.#widenAt;
      }
    }
    this.#sequence = list.sequence;

    const routed = new Set(retainedRoutes.map(route => idKey(route.id)));
    const order = rendezvousOrder(this.#credentialId, list.nodes.map(node => node.id));
    const connect = order.slice(0, this.#windows * windowSize)
      .map(idKey)
      .filter(id => !routed.has(id))
      .map(id => listed.get(id)!);
    return { connect, retainedRoutes, twoWayRoutes, nextCheckAt };
  }
}
