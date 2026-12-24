import assert from "node:assert/strict";
import { createHash, createPrivateKey, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { relayCrypto } from "./crypto.ts";
import { chunks, closeFrame, dataFrame, decideGeneration, earlyFrame, echoFrame, heartbeatFrame, readHeartbeat } from "./frames.ts";
import { createNoise } from "./noise.ts";
import { beginPair, replyPair } from "./index.ts";
import { acknowledgeAfter, arrivedCopy, resendAfter } from "./resend.ts";

const vectors = JSON.parse(readFileSync(new URL("../vectors/e2e-relay-vectors.json", import.meta.url), "utf8"));
const bytes = (hex: string) => Buffer.from(hex, "hex");
const payload = (envelope: string) => bytes(envelope).subarray(72);
const signingKey = (seed: string) => createPrivateKey({
  key: Buffer.concat([bytes("302e020100300506032b657004220420"), bytes(seed)]),
  format: "der", type: "pkcs8",
});
const { e, p, pairing_cases: cases, active_ik: active } = vectors;
const expectedE = bytes(e.static_public);
const expectedP = bytes(p.static_public);
const pair = (body: string) => [bytes(vectors.credential_id), bytes(e.id), bytes(body).subarray(-32)] as const;

function endpoint(vector: typeof active, who: "e" | "p") {
  return relayCrypto(options => createNoise(options, bytes(vector[who + "_ephemeral_seed"])));
}

for (const [name, entry] of Object.entries(cases)) {
  const vector = entry as typeof cases.valid;
  test(`R1 pairing: ${name}`, async () => {
    const record = pair(vector.pair_body);
    const initiator = await endpoint(vector, "p").beginPair({
      pair: record, staticSeed: bytes(p.static_seed), peer: expectedE, psk: bytes(vector.psk_at_p),
      signingKey: signingKey(p.signing_seed),
    });
    assert.deepEqual(initiator.message1, payload(vector.message_1));
    const responder = await endpoint(vector, "e").replyPair({
      pair: record, staticSeed: bytes(e.static_seed), psk: bytes(vectors.pairing_psk),
      signingKey: signingKey(e.signing_seed), pendingSignature: bytes(vector.p_signature),
    }, initiator.message1);
    assert.deepEqual(responder.message2, payload(vector.message_2));
    const frame = payload(vector.confirmation);
    if (name === "valid") {
      assert.deepEqual(initiator.finish(responder.message2), frame);
      assert.deepEqual(responder.confirm(frame), {
        peer: expectedP, signature: bytes(vector.activation.request.e_signature),
      });
    } else {
      if (name === "unknown_psk") assert.throws(() => initiator.finish(responder.message2), /^Error: handshake_failed$/);
      assert.throws(() => responder.confirm(frame), /^Error: confirmation_failed$/);
      initiator.close();
    }
    assert.throws(() => responder.confirm(frame), /^Error: confirmation_failed$/);
  });
}

const record = pair(cases.valid.pair_body);
const pOptions = { pair: record, staticSeed: bytes(p.static_seed), peer: expectedE };
const eOptions = { pair: record, staticSeed: bytes(e.static_seed), peer: expectedP };

test("R1 active IK exchanges exact transport bytes in both directions and chunks at the wire limit", async () => {
  const initiator = await endpoint(active, "p").beginSession(pOptions);
  assert.deepEqual(initiator.message1, payload(active.message_1));
  const responder = await endpoint(active, "e").replySession(eOptions, initiator.message1);
  assert.deepEqual(responder.message2, payload(active.message_2));
  const phone = initiator.finish(responder.message2);
  for (const [i, sender, receiver] of [[0, phone, responder.session], [1, responder.session, phone]] as const) {
    const clear = bytes(active.data[i].plaintext);
    const frame = payload(active.data[i].envelope);
    assert.deepEqual(sender.seal(clear), [frame]);
    assert.deepEqual(receiver.open(frame), clear);
  }
  const large = randomBytes(65520);
  const chunks = phone.seal(large);
  assert.deepEqual(chunks.map(chunk => chunk.length), [65535, 17]);
  assert.deepEqual(Buffer.concat(chunks.map(chunk => responder.session.open(chunk))), large);
  assert.deepEqual(responder.session.open(phone.seal(Buffer.alloc(0))[0]), Buffer.alloc(0));
  assert.throws(() => responder.session.open(chunks[0]), /^Error: handshake_failed$/);
  assert.throws(() => responder.session.seal(Buffer.from("closed")), /^Error: handshake_failed$/);
  phone.close();
});

test("active IK rejects an unexpected pin before yielding transport", async () => {
  const initiator = await endpoint(active, "p").beginSession(pOptions);
  await assert.rejects(endpoint(active, "e").replySession({ ...eOptions, peer: expectedE }, initiator.message1),
    /^Error: handshake_failed$/);
  initiator.close();
});

test("normal SDK pairing uses fresh ephemerals and requires proof of the PSK", async () => {
  const psk = randomBytes(32);
  const initiatorOptions = { ...pOptions, psk, signingKey: signingKey(p.signing_seed) };
  const responderOptions = {
    ...eOptions, psk, signingKey: signingKey(e.signing_seed), pendingSignature: bytes(cases.valid.p_signature),
  };
  const honest = await beginPair(initiatorOptions);
  const withoutP = await beginPair({ ...initiatorOptions, psk: randomBytes(32) });
  const another = await beginPair(initiatorOptions);
  assert.notDeepEqual(honest.message1, another.message1);
  another.close();
  const accepted = await replyPair(responderOptions, honest.message1);
  const rejected = await replyPair(responderOptions, withoutP.message1);
  assert.deepEqual(accepted.confirm(honest.finish(accepted.message2)).peer, expectedP);
  assert.equal(rejected.message2.length, 48);
  assert.throws(() => withoutP.finish(rejected.message2), /^Error: handshake_failed$/);
  assert.throws(() => rejected.confirm(randomBytes(176)), /^Error: confirmation_failed$/);
});

test("an authenticated confirmation cannot authorize a forged pending signature", async () => {
  const psk = randomBytes(32);
  const initiator = await beginPair({ ...pOptions, psk, signingKey: signingKey(p.signing_seed) });
  const responder = await replyPair({
    ...eOptions, psk, signingKey: signingKey(e.signing_seed), pendingSignature: Buffer.alloc(64),
  }, initiator.message1);
  assert.throws(() => responder.confirm(initiator.finish(responder.message2)), /^Error: confirmation_failed$/);
});

const v1 = JSON.parse(readFileSync(new URL("../vectors/e2e-relay-v1-session-vectors.json", import.meta.url), "utf8"));

test("v1 derives the pin secret and authenticates a provisional session", async () => {
  const pairing = cases.valid;
  const psk = bytes(vectors.pairing_psk);
  const pairingStart = await endpoint(pairing, "p").beginPairV1({
    ...pOptions, psk, signingKey: signingKey(p.signing_seed),
  });
  const pairingReply = await endpoint(pairing, "e").replyPairV1({
    ...eOptions, psk, signingKey: signingKey(e.signing_seed), pendingSignature: bytes(pairing.p_signature),
  }, pairingStart.message1);
  const { message3, pairSecret, open } = pairingStart.finish(pairingReply.message2)!;
  assert.deepEqual(message3, payload(pairing.confirmation));
  assert.deepEqual(pairSecret, bytes(v1.pair_secret));
  const certificate = randomBytes(3534);
  const confirmed = pairingReply.confirm(message3, certificate)!;
  assert.deepEqual(confirmed.pairSecret, pairSecret);
  assert.deepEqual(confirmed.record.subarray(160), bytes(pairing.activation.request.e_signature));
  assert.deepEqual(open(confirmed.message4), Buffer.concat([confirmed.record, certificate]));
  pairingStart.close();
  pairingReply.close();

  const oldPhone = await endpoint(v1.old, "p").beginSessionV1({ ...pOptions, pairSecret });
  const oldComputer = await endpoint(v1.old, "e").replySessionV1({ ...eOptions, pairSecret }, oldPhone.message1);
  const oldReady = oldPhone.finish(oldComputer.message2, bytes(v1.heartbeat));
  assert.deepEqual(oldComputer.session.open(oldReady.heartbeat), bytes(v1.heartbeat));

  const phone = await endpoint(v1, "p").beginSessionV1({ ...pOptions, pairSecret });
  assert.deepEqual(phone.message1, bytes(v1.message_1));
  const computer = await endpoint(v1, "e").replySessionV1({ ...eOptions, pairSecret }, phone.message1);
  assert.deepEqual(computer.message2, bytes(v1.message_2));
  assert.throws(() => computer.session.seal(Buffer.from("too early")), /handshake_failed/);
  assert.equal(computer.session.open(bytes(v1.old.frame)), undefined);
  assert.deepEqual(oldComputer.session.open(bytes(v1.old.frame)), bytes(v1.old.clear));
  assert.equal(computer.session.open(bytes(v1.forged_frame)), undefined);
  assert.equal(oldComputer.session.open(bytes(v1.forged_frame)), undefined);
  assert.throws(() => computer.session.seal(Buffer.from("still provisional")), /handshake_failed/);
  const [offer] = computer.session.seal(bytes(v1.heartbeat));
  const ready = phone.finish(computer.message2, bytes(v1.heartbeat));
  assert.deepEqual(ready.session.open(offer), bytes(v1.heartbeat));
  assert.deepEqual(ready.heartbeat, bytes(v1.first_frame));
  const data = Buffer.concat([Buffer.of(1), Buffer.alloc(8), Buffer.from("hello E")]);
  assert.deepEqual(ready.session.seal(data), [bytes(v1.second_frame)]);
  assert.deepEqual(computer.session.open(bytes(v1.second_frame)), data);
  assert.deepEqual(computer.session.open(ready.heartbeat), bytes(v1.heartbeat));
  assert.equal(computer.session.open(ready.heartbeat), undefined);
  assert.deepEqual(ready.session.open(computer.session.seal(data)[0]), data);

  const wrong = await endpoint(v1, "p").beginSessionV1({ ...pOptions, pairSecret: bytes(v1.wrong_pair_secret) });
  assert.deepEqual(wrong.message1, phone.message1);
  assert.throws(() => wrong.finish(computer.message2, bytes(v1.heartbeat)), /handshake_failed/);
  oldReady.session.close();
  oldComputer.session.close();
  ready.session.close();
  computer.session.close();
});

test("A3 data, heartbeat and close frames match the reference bytes", () => {
  const { data, heartbeat, close } = v1.session_layer.frames;
  assert.deepEqual(dataFrame(0x0102030405060708n, bytes("00ff72656c6179")), bytes(data));
  const fields = { nodeId: bytes(heartbeat).subarray(1, 33), counter: 0x0102030405060708n,
    delivered: 0x1112131415161718n, nodeListSequence: 4n, offered: 9n, current: 10n };
  assert.deepEqual(heartbeatFrame(fields), bytes(heartbeat));
  assert.deepEqual(readHeartbeat(bytes(heartbeat)), fields);
  assert.deepEqual(closeFrame, bytes(close));
  assert.deepEqual(earlyFrame, bytes(v1.session_layer.frames.early));
  assert.deepEqual(echoFrame(0x0102030405060708n), bytes("050102030405060708"));
});

test("A3 both ends decide on the reference generation, and keep theirs only to continue", () => {
  for (const { e_offer, p_offer, generation, action } of v1.generation_decisions) {
    const [e, p, expected] = [e_offer, p_offer, generation].map(value => BigInt("0x" + value));
    assert.deepEqual([decideGeneration(e, p), decideGeneration(p, e)], [expected, expected]);
    assert.equal(expected === e && expected === p, action === "continue");
  }
});

test("A3 messages are chunked at 65,502 bytes", () => {
  const { cases: chunking, input_pattern: pattern } = v1.session_layer.chunking;
  for (const { input_length: length, frames } of chunking) {
    const sent = chunks(Buffer.alloc(length, bytes(pattern))).map((body, i) => dataFrame(BigInt(i), body));
    assert.deepEqual(sent.map(frame => ({ header: frame.subarray(0, 9).toString("hex"),
      plaintext_sha256: createHash("sha256").update(frame).digest("hex"), transport_payload_length: frame.length + 24 })), frames);
  }
});

test("resends follow the measured waits, between 200 ms and 5 seconds, as in the vectors", () => {
  const { acknowledge_after_ms, resend_after, arrived_copy } = v1.session_layer.acknowledgement;
  assert.equal(acknowledgeAfter, acknowledge_after_ms);
  for (const { trip_ms, waits: timed, misses, frame_bytes: bytes, resend_after_ms } of resend_after) {
    const waits = timed.map((wait: { ms: number; frame_bytes: number }) => ({ ms: wait.ms, bytes: wait.frame_bytes }));
    assert.equal(resendAfter({ trip: trip_ms ?? Infinity, waits, misses, bytes }), resend_after_ms);
  }
  for (const { copies, node, counter, arrived } of arrived_copy) {
    const sent = copies.map((copy: { node: string; counter: number }) => ({ node: copy.node, counter: BigInt(copy.counter), at: 0, resend: false }));
    assert.equal(arrivedCopy(sent, node, BigInt(counter)), arrived === null ? undefined : sent[arrived]);
  }
});
