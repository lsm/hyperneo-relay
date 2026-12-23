import { createHash, createPublicKey, verify } from "node:crypto";
import { productionCoreKey } from "./production-defaults.ts";

/**
 * Trusted core public keys, each `ed25519_public (32) || mldsa_public (1952)`.
 * Pin new keys before the core signs with them.
 */
export const embeddedCoreKeys: readonly Uint8Array[] = [productionCoreKey];

export const coreClockSkew = 300n;
const maxWindow = 86_400n;
const trailer = 8 + 64 + 3309;
const ed25519SPKI = Buffer.from("302a300506032b6570032100", "hex");
const mldsa65SPKI = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const fail = (code: string): never => { throw new Error(code); };
// Ed25519 signs label || 0x00 || SHA-512(domain || body), a fixed 93 bytes.
const ed25519Label = Buffer.from("relay-v1/core-ed25519-sha512\0");

function coreKey(wire: Uint8Array) {
  if (wire.length !== 32 + 1952) throw new RangeError("Relay core keys must be 1984 bytes");
  const raw = Buffer.from(wire);
  return {
    id: createHash("sha256").update(raw).digest().subarray(0, 8),
    ed25519: createPublicKey({ key: Buffer.concat([ed25519SPKI, raw.subarray(0, 32)]), format: "der", type: "spki" }),
    mldsa: createPublicKey({ key: Buffer.concat([mldsa65SPKI, raw.subarray(32)]), format: "der", type: "spki" }),
  };
}

/** Returns the body once both signature halves verify under the trusted key named by the key ID. */
export function openCoreObject(domain: string, signed: Uint8Array, trusted: readonly Uint8Array[]) {
  const wire = Buffer.from(signed);
  if (wire.length < trailer) fail("malformed");
  const body = wire.subarray(0, wire.length - trailer);
  const id = wire.subarray(body.length, body.length + 8);
  const key = trusted.map(coreKey).find(key => key.id.equals(id)) ?? fail("unknown_key");
  const message = Buffer.concat([Buffer.from(domain), body]);
  const ed = wire.subarray(body.length + 8, body.length + 72);
  const pq = wire.subarray(body.length + 72);
  const edInput = Buffer.concat([ed25519Label, createHash("sha512").update(message).digest()]);
  if (!verify(null, edInput, key.ed25519, ed) || !verify(null, message, key.mldsa, pq)) fail("bad_signature");
  return body;
}

// Byte offsets of the validity fields that precede any variable-length part of each body.
const windows: Record<string, { size?: number; from?: number; to: number }> = {
  "relay-v1/endpoint-cert\0": { size: 153, from: 129, to: 137 },
  "relay-v1/pending\0": { size: 168, to: 160 },
  "relay-v1/node-list\0": { from: 8, to: 16 },
};

export function coreValidity(domain: string, body: Buffer, now: number) {
  const window = windows[domain];
  if (!window) return;
  if (body.length < window.to + 8 || window.size !== undefined && body.length !== window.size) fail("malformed");
  const notBefore = window.from === undefined ? 0n : body.readBigInt64BE(window.from);
  const notAfter = body.readBigInt64BE(window.to);
  if (notBefore < 0n || notAfter < notBefore || window.from !== undefined && notAfter - notBefore > maxWindow) {
    fail("malformed");
  }
  if (now < notBefore - coreClockSkew) return "not_yet_valid";
  if (now > notAfter + coreClockSkew) return "expired";
}

/**
 * Verifies a core-signed v1 object and its validity at `now` (Unix seconds),
 * allowing 300 seconds of clock skew. Revocation lists have no validity period.
 * Throws `malformed`, `unknown_key`, `bad_signature`, `not_yet_valid` or `expired`.
 */
export function verifyCoreObject(domain: string, signed: Uint8Array, now: number,
  trusted: readonly Uint8Array[] = embeddedCoreKeys): Uint8Array {
  const body = openCoreObject(domain, signed, trusted);
  const invalid = coreValidity(domain, body, now);
  if (invalid) fail(invalid);
  return body;
}
