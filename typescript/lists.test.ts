import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { RelayListStore } from "./index.ts";

const vectors = JSON.parse(readFileSync(new URL("../vectors/e2e-relay-v1-vectors.json", import.meta.url), "utf8"));
const trusted = vectors.core_public_keys.map((key: string) => Buffer.from(key, "hex"));
const vector = (name: string) => vectors.vectors.find((entry: { name: string }) => entry.name === name);
const signed = (name: string) => Buffer.from(vector(name).signed, "hex");
const snapshot = signed("node list");
const certificate = signed("endpoint cert");

test("the SDK restores signed lists from disk and ignores older versions", () => {
  const directory = mkdtempSync(join(tmpdir(), "relay-lists-"));
  let now = 1_800_000_300;
  const open = () => new RelayListStore(directory, { trusted, snapshot, now: () => now });
  try {
    const store = open();
    assert.equal(store.currentNodes?.sequence, 7n);
    assert.equal(store.currentNodes?.issuedAt, 1_800_000_000n);
    assert.ok(store.discoveryNodes?.nodes[0].host);
    assert.throws(() => store.revocationsFor(certificate), /^Error: lists_required$/);
    assert.equal(store.updateNodes(signed("node list refreshed")), true);
    assert.equal(store.updateNodes(snapshot), false);
    assert.throws(() => store.updateNodes(signed("node list bad Ed25519")), /^Error: bad_signature$/);
    assert.throws(() => store.updateNodes(signed("node list zero core keys")), /^Error: malformed$/);

    assert.equal(store.updateRevocations(signed("revocation list")), true);
    assert.equal(store.updateRevocations(signed("revocation list refreshed")), true);
    assert.equal(store.updateRevocations(signed("revocation list")), false);
    assert.throws(() => store.updateRevocations(signed("revocation list impossible count")), /^Error: malformed$/);

    const restarted = open();
    assert.equal(restarted.currentNodes?.issuedAt, 1_800_000_300n);
    assert.equal(restarted.revocationsFor(certificate).issuedAt, 1_800_000_030n);
    now = 1_900_000_000;
    const expired = open();
    assert.equal(expired.currentNodes, undefined);
    assert.equal(expired.discoveryNodes?.issuedAt, 1_800_000_300n);
    assert.throws(() => expired.updateNodes(snapshot), /^Error: expired$/);

    writeFileSync(join(directory, "nodes"), signed("node list wrong ML-DSA key"));
    assert.equal(open().discoveryNodes?.issuedAt, 1_800_000_000n);
    assert.equal(new RelayListStore(directory, { trusted: [] }).discoveryNodes, undefined);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("higher sequences take precedence, and a signed list below the certificate floor is insufficient", () => {
  const directory = mkdtempSync(join(tmpdir(), "relay-lists-"));
  const ed = generateKeyPairSync("ed25519");
  const pq = generateKeyPairSync("ml-dsa-65");
  const publicKey = Buffer.concat([
    ed.publicKey.export({ type: "spki", format: "der" }).subarray(-32),
    pq.publicKey.export({ type: "spki", format: "der" }).subarray(-1952),
  ]);
  const keyID = createHash("sha256").update(publicKey).digest().subarray(0, 8);
  function withSequence(name: string, sequence: bigint) {
    const { domain, body: hex } = vector(name);
    const body = Buffer.from(hex, "hex");
    body.writeBigUInt64BE(sequence);
    const message = Buffer.concat([Buffer.from(domain), body]);
    const edInput = Buffer.concat([Buffer.from("relay-v1/core-ed25519-sha512\0"),
      createHash("sha512").update(message).digest()]);
    return Buffer.concat([body, keyID, sign(null, edInput, ed.privateKey), sign(null, message, pq.privateKey)]);
  }
  try {
    const store = new RelayListStore(directory, { trusted: [...trusted, publicKey],
      snapshot, now: () => 1_800_000_300 });
    assert.equal(store.updateNodes(withSequence("node list refreshed", 6n)), false);
    assert.equal(store.updateNodes(signed("node list refreshed")), true);
    assert.equal(store.updateNodes(withSequence("node list", 8n)), true);
    assert.equal(store.currentNodes?.sequence, 8n);
    assert.equal(store.currentNodes?.issuedAt, 1_800_000_000n);

    assert.equal(store.updateRevocations(withSequence("revocation list refreshed", 6n)), true);
    assert.throws(() => store.revocationsFor(certificate), /^Error: lists_required$/);
    assert.equal(store.updateRevocations(signed("revocation list")), true);
    assert.equal(store.revocationsFor(certificate).sequence, 7n);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("a fresh install verifies its production discovery list with default trust", () => {
  const directory = mkdtempSync(join(tmpdir(), "relay-production-"));
  try {
    const store = new RelayListStore(directory);
    assert.deepEqual(store.discoveryNodes?.nodes.map(node => node.host).sort(), [
      "chi.relay.hyperneo.dev", "nyc.relay.hyperneo.dev", "sjo.relay.hyperneo.dev",
    ]);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
