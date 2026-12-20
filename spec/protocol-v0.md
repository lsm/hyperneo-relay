# End-to-end relay protocol v0

This specifies version 0 of the end-to-end encrypted relay protocol.
Normative terms MUST, MUST NOT and SHOULD describe interoperable behavior.
E is the registered endpoint displaying the QR. P is the endpoint scanning it.

## Bytes and signatures

All binary lengths are in bytes. Integers in binary frames are unsigned and
big-endian. JSON byte strings are lowercase hex without a prefix. JSON objects
MUST have unique keys. `||` means byte concatenation. Domain strings below are
ASCII and include the final zero byte written as `\0`. SHA-256 yields 32 bytes.
Use raw Ed25519 (RFC 8032, no context or prehash) and raw 32-byte X25519 public
keys (RFC 7748). An Ed25519 signature is 64 bytes.

| Value | Exact input or encoding |
|---|---|
| Endpoint ID | `SHA-256(signing_public_key)` |
| Redemption hash | `SHA-256(r)` |
| Key-binding signature | `Ed25519("relay-v0/key-binding\0" \|\| encryption_public_key)` |
| Connection challenge signature | `Ed25519("relay-v0/connect\0" \|\| endpoint_id \|\| challenge)` |
| Pair record body | `"relay-v0/pair\0" \|\| credential_id \|\| E_id \|\| P_id` |
| Signed pair record | `credential_id \|\| E_id \|\| P_id \|\| P_signature \|\| E_signature` |

The credential and both endpoint IDs are 32 bytes each. Both endpoints sign
the identical pair record body with their own signing key. E and P are ordered
by role. The pending form has only P's signature. Reject equal endpoint IDs.
On registration the service MUST derive the ID and verify the key binding.
Signatures cover raw bytes as specified above, regardless of serialization.

## Connection and envelopes

Endpoints dial `wss://<relay-host>/v1/connect` on TLS port 443. The first
server message is a WebSocket text message with the UTF-8 JSON object
`{"type":"challenge","challenge":"<32 bytes>"}`. Generate the challenge with a
CSPRNG, bind it to this socket, and consume it on its first use. The endpoint
responds with `{"type":"authenticate","endpoint_id":"<32 bytes>","signature":"<64 bytes>"}`.
The relay verifies the signature against the registered signing key, verifies
the endpoint is not revoked, and checks account status and quota. Only
`{"type":"ready"}` completes authentication. Before readiness, accept only the
challenge response. On authentication failure return an error and close the
socket. A reconnect requires a new challenge.

Each routed envelope is one WebSocket binary message:

| Offset | Bytes | Field |
|---|---:|---|
| 0 | 32 | to (destination endpoint ID) |
| 32 | 32 | from (source endpoint ID) |
| 64 | 1 | kind (1 handshake, 2 data, 3 close, 4 notification) |
| 65 | 1 | wake (0 or 1) |
| 66 | 4 | store_ttl (seconds) |
| 70 | 2 | payload length |
| 72 | length | payload |

Reject a truncated header, unknown kind or wake value, or a length that fails
to match the message size exactly. The relay MUST match `from` to the socket's
authenticated ID and route only as allowed by the current pair state. Endpoints
MUST check both IDs and the expected frame kind against the local session.
Handshake and data payloads are one complete Noise message. A close envelope
has an empty payload and only ends session state. For kinds 1–3, `wake` and
`store_ttl` MUST be zero.

### Notification queue

Kind 4 carries an independently encrypted notice from E to P in an active
pair. The payload is `nonce || ciphertext || tag`, 29–2800 bytes. Use
AES-256-GCM with the pair's separate notification key, a fresh random 12-byte
nonce, a 16-byte tag, and `credential_id || E_id || P_id` as associated data.
The node treats the payload as opaque and forwards it immediately if P
is online. If P is offline, a zero `store_ttl` returns `peer_offline`.
Otherwise the node stores the opaque envelope and replies with
`{"type":"notification_stored"}`. The node caps the queue at 64 notices per
recipient and returns `account_unavailable` when it is full. It discards
notices after their TTL or revocation of either endpoint.

After pairing, P can send `{"type":"register_apns","credential_id":"...","token":"..."}`
on its authenticated socket. The node verifies that P owns an active pair with
that credential, saves the lowercase hex APNs device token for the endpoint,
and replies `{"type":"apns_registered"}`. Registration replaces the endpoint's
previous token. The node deletes it when the endpoint is revoked.

If P is offline, `wake = 1` requests APNs delivery for a stored notice. The
APNs alert uses `mutable-content: 1` and contains two Base64 fields, `pair`
for the associated data and `sealed` for the encrypted payload. Its fallback
alert is generic. The topic and environment are sender configuration. APNs
acceptance removes the queued copy. An unavailable sender or a failed APNs
request leaves it queued until drain, revocation or expiry.

P can send `{"type":"take_notifications"}` on an authenticated socket.
The node removes and sends the unexpired envelopes for that endpoint in
insertion order, followed by `{"type":"notifications_drained"}`. Like the
immediate path, draining is best effort. The node does not replay a drained
notice if the socket closes during delivery. Endpoints should handle these
messages outside the Noise session frame sequence.

### Relay errors

A relay error on the socket is a text message
`{"type":"error","code":"<code>"}` sent to the requester. Pair operations use
the same codes. Handshake and confirmation errors are local and MUST NOT
disclose plaintext or detailed cryptographic failures to the relay.

| Code | Meaning |
|---|---|
| `invalid_message` | Invalid encoding, fields, length, reserved value, or source |
| `authentication_failed` | Missing or invalid endpoint authentication or key-binding signature |
| `account_unavailable` | Account status or quota prevents use |
| `revoked` | An endpoint that may authenticate for the operation is revoked |
| `invalid_credential` | Unknown credential or redemption hash mismatch |
| `credential_used` | Matching credential already redeemed |
| `expired` | A known credential or pending pair has reached its deadline |
| `pair_not_allowed` | Pair absent or inactive for this operation, wrong phase, or caller lacks permission |
| `invalid_pair_signature` | An endpoint's required signature over the pair body fails |
| `peer_offline` | An otherwise routable recipient has no ready connection |
| `handshake_failed` | Local Noise or pinned-key check failed |
| `confirmation_failed` | Local confirmation decryption or identity check failed |

A request to route to an unrelated endpoint returns `pair_not_allowed`.
An expired pending record returns `expired` while it is known and
`pair_not_allowed` after deletion.

## Pair lifecycle and pins

1. E generates independent, fresh 32-byte random values `r` and `p`. The
   service issues a random credential ID bound to E and its account. The
   credential expires 600 seconds after issuance. The service stores
   `SHA-256(r)`. The QR is a UTF-8 JSON object with `version` (number 0),
   `relay_host` (TLS DNS hostname), `e_id`, `e_signing_key`,
   `e_encryption_key`, `credential_id`, `r`, and `p`. P checks the version,
   sizes and derived E ID, then pins both E public keys for this attempt
   directly from the QR. Neither endpoint sends `p` to the service.
2. P generates both keypairs and submits the credential ID, `r`, its registered
   key material (the two public keys and binding signature) and its signature
   on the pair body. In one transaction, the service checks the matching
   redemption hash, expiry, unused status, E/account eligibility, P key
   binding and P pair signature. P's ID must be new, including with respect
   to revoked IDs. It consumes the credential, registers P
   under the same account and creates the pending record, expiring 600 seconds
   after redemption. A failed transaction changes none of these. A second
   redemption cannot register another endpoint.
3. The pending route is keyed by the ordered E/P IDs. The authenticated peers
   receive the pending record, including P's signature, to select the local
   attempt. Pending allows only the three messages below, in order, once each
   per record. An offline recipient does not advance the stage. An interrupted
   attempt that cannot complete requires a fresh credential and QR.
4. E creates its pair signature only after the confirmation checks below. It
   stores P's pin before sending the activation request. The relay atomically
   activates the same pending tuple only after the third frame has been
   forwarded, before expiry, with neither endpoint revoked and both record
   signatures valid. Repeating the same signed activation after success has
   the same result. P verifies the active record against the E key from the
   QR and its own signed tuple before committing the pin. An active result
   lost during disconnection can be recovered by reading the active record
   as an authenticated member of the pair. Discard the pairing transport
   and erase the pairing secrets at completion or when abandoning the attempt.
5. At the deadline, the relay MUST reject use of a credential or pending
   record even if cleanup has not run. Delete expired pending records and
   drop incomplete handshakes and temporary pins. Expiry never reopens a
   consumed credential. P's registration and route activation are distinct.
6. The account can revoke any of its endpoints. A ready endpoint can revoke
   itself or an endpoint with which it has an active pair. Persist revocation
   before acknowledging it, invalidate the endpoint's credentials, pending
   records and active pairs, close its sockets, and reject authentication and
   forwarding thereafter. A local revocation removes the peer pin and closes
   that peer's sessions. When a relay disregards revocation, peer-pin removal
   is the endpoint's enforcement boundary.

### Activation messages

E submits the signature to the relay on its ready socket as one UTF-8 JSON
WebSocket text message:

```json
{"type":"activate_pair","credential_id":"<32 bytes>","p_id":"<32 bytes>","e_signature":"<64 bytes>"}
```

The byte strings use the hex encoding above. The relay takes E's ID from the
authenticated socket and uses all three IDs to look up the pair. It verifies
E's signature over the pair record body. On success it replies on that socket
with one text message:

```json
{"type":"pair_active","record":"<224 bytes>"}
```

`record` is the hex-encoded signed pair record. The same valid request for
the same active pair returns the same record. Failures use the relay error
format above. The relay handles these control messages itself and routes
the three pending binary messages between E and P.

## Noise handshake and confirmation

Follow [Noise revision 34](https://noiseprotocol.org/noise.html). Use the pair
record body (including its domain string) as the Noise prologue in both modes.
All handshake payloads are empty. Use fresh ephemeral keys every time.

Pairing uses `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, with P initiating against
the pinned E encryption key and `p` in PSK slot 2:

1. P → E, kind handshake, Noise message 1.
2. E → P, kind handshake, Noise message 2. E has finished Noise writing, but
   still has no proof that P knows `p`.
3. P → E, kind data, Noise transport message at P's send nonce 0. It encrypts
   exactly 160 bytes:
   `P_id || P_signing_public_key || P_encryption_public_key || key_binding_signature`.
   The ciphertext is 176 bytes. P sends it only after authenticating
   message 2. E decrypts it and requires all of the following:
   - The encryption public key equals the peer static key obtained from Noise.
   - The signing key verifies the binding signature over that encryption key.
   - The signing key hashes to the ID in the frame.
   - That ID equals P's ID in the pending record, whose P signature verifies
     with the same signing key.

Any failure discards the handshake without pinning P or signing the record.
No application bytes are released during pairing.

After activation P initiates `Noise_IK_25519_ChaChaPoly_BLAKE2s` with the same
prologue and the pinned E encryption key. One session per pair is current. Each
peer MUST compare the remote static key obtained from Noise against its pin
before allowing application data. A missing pin or comparison failure closes
the session. Data uses the ordered, stateful Noise transport.

A Noise message MUST be at most 65,535 bytes (65,519 application plaintext
bytes per ChaChaPoly transport frame). Larger messages require SDK chunking.
When a stream starts over, after a restart or a new session generation, a
chunked message may be partly delivered. An SDK that chunks MUST tell the
application, which discards partial messages and resets its framing state.
Discard session keys on disconnect, close, cryptographic failure, local
revocation or replacement. Every reconnect requires a fresh handshake. End
the session after 24 hours from handshake completion or when either direction
has sent 2^32 transport messages, whichever comes first. Use a fresh handshake
before sending further data. There is no in-session rekey or ciphertext replay
across sessions.

## Reference implementation and vectors

The responder reads the Noise remote static key immediately after message 1,
before a library discards handshake state. For a Rust client use
[`snow`](https://docs.rs/snow/0.10.0/snow/struct.TransportState.html), which
exposes `get_remote_static()` and supports both patterns. Other SDKs must
expose the actual Noise remote static key to run the same checks.

The [reference vectors](../vectors/e2e-relay-vectors.json) contain synthetic
keys, exact signed bytes, ciphertexts and expected outcomes. Private inputs and
fixed ephemerals are for reproducibility in this fixture only. The TypeScript
and Swift SDKs in this repository replay them in their tests.
