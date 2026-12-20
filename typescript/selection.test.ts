import assert from "node:assert/strict";
import test from "node:test";
import * as sdk from "./index.ts";

const credential = Buffer.alloc(32, 91);
const ids = sdk.rendezvousOrder(credential, Array.from({ length: 32 }, (_, i) => Buffer.alloc(32, i + 1)));
const nodes = ids.map(id => ({ id, signingKey: Buffer.alloc(32, id[0] + 32) }));
const list = (sequence: number, members = nodes.slice(3, 12)) => ({ sequence: BigInt(sequence), nodes: members });
const ack = (sent: number, received: number) => ({ sentAt: sent * 1_000, receivedAt: received * 1_000 });

test("S14 keeps a healthy later route through list changes and dials from the new first window", () => {
  const selection = new sdk.RelayNodeSelection(credential);
  const initial = list(1);
  assert.deepEqual(selection.select(0, initial, []).connect, nodes.slice(3, 6));
  assert.deepEqual(selection.select(10_000, initial, []).connect, nodes.slice(3, 9));
  assert.deepEqual(selection.select(20_000, initial, []).connect, nodes.slice(3, 12));

  const later = { ...nodes[10], evidence: [ack(20, 21)] };
  const healthy = selection.select(21_000, initial, [later]);
  assert.deepEqual(healthy.twoWayRoutes, [later]);

  for (const sequence of [2, 3, 4]) {
    const next = list(sequence, nodes.slice(4 - sequence, 12));
    const selected = selection.select((20 + sequence) * 1_000, next, [later]);
    assert.deepEqual(selected.connect, next.nodes.slice(0, 3));
    assert.deepEqual(selected.retainedRoutes, [later]);
    assert.deepEqual(selected.twoWayRoutes, [later]);
  }

  const replacement = { ...later, signingKey: Buffer.alloc(32, 200) };
  const changed = selection.select(25_000, list(5, [...nodes.slice(0, 10), replacement]), [later]);
  assert.deepEqual(changed.retainedRoutes, []);
  assert.deepEqual(changed.twoWayRoutes, []);
  assert.equal(changed.nextCheckAt, 35_000);
});

// The two ends rank independent sets of reachable nodes. The survivors first meet in window three.
const surviving = nodes[31];
const reachable = (offset: number) => [
  [...nodes.slice(offset, offset + 8), surviving],
  [...nodes.slice(12 + offset, 20 + offset), surviving],
];

test("S15 both ends reach the surviving node after their only two-way route fails", () => {
  const failed = { ...nodes[0], evidence: [ack(0, 0)] };
  for (const members of reachable(1)) {
    const selection = new sdk.RelayNodeSelection(credential);
    const initial = list(1, [failed, ...members]);
    assert.deepEqual(selection.select(0, initial, [failed]).twoWayRoutes, [failed]);
    assert.equal(selection.select(1_000, initial, []).nextCheckAt, 11_000);
    assert.deepEqual(selection.select(11_000, initial, []).connect, initial.nodes.slice(0, 6));

    const next = list(2, members);
    const afterRefresh = selection.select(15_000, next, []);
    assert.deepEqual(afterRefresh.connect, members.slice(0, 6));
    assert.equal(afterRefresh.nextCheckAt, 21_000);
    assert.deepEqual(selection.select(21_000, next, []).connect, members);
    assert.equal(selection.select(30_000, list(3, [...members].reverse()), []).connect.length, 9);
  }
});

test("S16 both ends open window three at 20 seconds with new lists every five seconds", () => {
  const selections = [new sdk.RelayNodeSelection(credential), new sdk.RelayNodeSelection(credential)];
  for (let seconds = 0; seconds <= 20; seconds += 5) {
    const offset = seconds / 5;
    const expectedCount = (1 + Math.floor(seconds / 10)) * 3;
    const candidates = reachable(offset).map((members, i) => {
      const selected = selections[i].select(seconds * 1_000, list(offset + 1, members), []);
      assert.deepEqual(selected.connect, members.slice(0, expectedCount));
      return selected.connect;
    });
    assert.deepEqual(candidates[0].filter(node => candidates[1].includes(node)),
      seconds < 20 ? [] : [surviving]);
  }
});

test("S36 expires an acknowledgment from its older send time even if heartbeats still arrive", () => {
  const selection = new sdk.RelayNodeSelection(credential);
  const initial = list(1);
  const route = { ...nodes[3], evidence: [ack(0, 5), ack(0, 10), ack(0, 14)] };
  assert.deepEqual(selection.select(14_999, initial, [route]).twoWayRoutes, [route]);
  const expired = selection.select(15_000, initial, [route]);
  assert.deepEqual(expired.twoWayRoutes, []);
  assert.deepEqual(expired.retainedRoutes, [route]);
  assert.equal(expired.nextCheckAt, 25_000);
  assert.deepEqual(selection.select(24_999, initial, [route]).connect, nodes.slice(4, 6));
  assert.deepEqual(selection.select(25_000, initial, [route]).connect, nodes.slice(4, 9));
});
