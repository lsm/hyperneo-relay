import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { verifyCoreObject } from "./index.ts";

const file = JSON.parse(readFileSync(new URL("../vectors/e2e-relay-v1-vectors.json", import.meta.url), "utf8"));
const bytes = (hex: string) => Buffer.from(hex, "hex");
const trusted = file.core_public_keys.map(bytes);
// Body layout checks (endpoint ID derivation, node and revocation list fields) come with list storage.
const bodyChecks = new Set(["endpoint cert wrong ID", "node list zero core keys",
  "node list missing core keys and link ports", "node list truncated core key", "revocation list impossible count"]);

function outcome(vector: { domain: string; signed: string; now: number }) {
  try {
    const body = verifyCoreObject(vector.domain, bytes(vector.signed), vector.now, trusted);
    return Buffer.from(body).toString("hex");
  } catch (error) {
    return (error as Error).message;
  }
}

for (const vector of file.vectors.filter((v: { name: string }) => !bodyChecks.has(v.name))) {
  test(`core signature: ${vector.name}`, () => {
    const want = vector.expected === "ok" ? vector.body : vector.expected.replaceAll(" ", "_");
    assert.equal(outcome(vector), want);
  });
}

test("core signature: the hybrid negatives are rejected", () => {
  const named = (name: string) => file.vectors.find((v: { name: string }) => v.name === name);
  assert.equal(outcome(named("node list bad Ed25519")), "bad_signature");
  assert.equal(outcome(named("node list wrong ML-DSA key")), "bad_signature");
  assert.equal(outcome(named("node list Ed25519 over m")), "bad_signature");
  assert.equal(outcome(named("endpoint cert unknown key")), "unknown_key");
  assert.equal(outcome(named("node list Ed25519 only")), "malformed");
});

test("core signature: the embedded key set does not trust the synthetic vector keys", () => {
  const valid = file.vectors.find((v: { name: string }) => v.name === "node list");
  assert.throws(() => verifyCoreObject(valid.domain, bytes(valid.signed), valid.now), /^Error: unknown_key$/);
});

test("core signature: a domain swap fails both signatures", () => {
  const cert = file.vectors.find((v: { name: string }) => v.name === "endpoint cert");
  assert.equal(outcome({ ...cert, domain: "relay-v1/pending\0" }), "bad_signature");
});
