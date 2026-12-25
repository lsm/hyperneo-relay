# hyperneo-relay (TypeScript)

TypeScript SDK for the HyperNeo end-to-end encrypted relay protocol. It needs
Node 26.13.1 or newer.

It is not published to npm. Each GitHub release carries the built package,
including the Noise Wasm:

```sh
npm install https://github.com/lsm/hyperneo-relay/releases/download/v0.3.8/hyperneo-relay-0.3.8.tgz
```

In `package.json` that is
`"hyperneo-relay": "https://github.com/lsm/hyperneo-relay/releases/download/v0.3.8/hyperneo-relay-0.3.8.tgz"`.

```ts
import { beginPair, replyPair, RelayListStore, connectNode } from "hyperneo-relay";
```

To build from source, run `npm ci`, `npm run build:wasm` (Go 1.27.4 builds the
pinned Noise dependency to Wasm), `npm run build` and `npm test`.

- Call `verifyCoreObject(domain, signed, now)` on every core-signed v1 object
  (certificate, pending ticket, node list, revocation list). It returns the body
  only when the Ed25519 and ML-DSA-65 signatures both verify under one key in
  `embeddedCoreKeys`, and the time is within the object's validity plus 300
  seconds of skew. It throws `malformed`, `unknown_key`, `bad_signature`,
  `not_yet_valid` or `expired`. The embedded set holds
  the production core key.
- Use one `RelayListStore(directory)` per cache directory. Feed it signed bytes
  through `updateNodes` and `updateRevocations`; each returns whether it saved
  a newer list. Use `currentNodes` for an unexpired list and `discoveryNodes`
  to reach a node and verify its challenge before fetching current lists.
  `revocationsFor(certificate)` throws `lists_required` until the stored list
  covers the certificate's revocation floor. A release embeds the
  production node-list snapshot alongside its core keys.
- `connectNode(store, { host, port }, { certificate, key })` opens
  `/v1/connect`, checks the node's signed challenge against the stored list,
  fetches lists once before authenticating when the node's are newer, and
  resolves with `{ socket, nodeId }` after `ready`. It rejects with the error
  code, such as `unknown_node` (also sent to the node) or `lists_required`.
  Pass the pairing's HTTPS core URL as `new RelayListStore(directory, { coreUrl })`
  to poll for signed lists while connected. The SDK falls back to the connected
  nodes when the core is unavailable and the list has less than an hour left.
  Observe the returned socket's `close` event to release any route or pending
  pairing state for that connection when its node loses list membership.
- At startup call `recoverLists(store, { signal })` before connecting. It returns
  at once when the stored list is unexpired. Otherwise it asks the saved or
  embedded nodes, and after 30 seconds also the core, until one supplies a
  valid list or `signal` aborts. Without a `coreUrl` it asks only the nodes.
- `coreRequest(store, { method, path, headers, body }, signal)` sends a request
  to `coreUrl` through the listed nodes or DNS and returns `{ status, body }`.
  It may send the same bytes through up to three nodes, so a request that
  changes anything must be one the core can recognize as a repeat. It rejects
  with `core_unreachable`. The core accepts only TLS 1.3 with `X25519MLKEM768`,
  which Node 26.13.1 offers by default.
- Call `rendezvousOrder(credentialID, nodeIDs)` with raw 32-byte IDs from a
  verified v1 node list. Use the returned order in successive retry windows of
  three nodes. For an active pair, use one `RelayNodeSelection(credentialID)`.
  Call `select(now, verifiedList, activeRoutes)` when any input changes or
  `nextCheckAt` is due. Use a monotonic clock in milliseconds for `now` and
  the route's evidence timestamps. The result identifies nodes to dial and
  routes to retain, including which routes have fresh two-way evidence. Supply
  only acknowledgments from the current authenticated session for actual sends
  through that same route.
- `RelayRoutes(store, { certificate, key }, { onEnvelope })` runs that selection
  over real connections. Use one per endpoint and call `addPair()` for each
  active pair. It dials nodes, installs routes and resends every request until
  the node confirms it. `routes(credentialID)` returns the nodes to send
  envelopes through, and `onEnvelope` receives them. Pass a certificate from
  `renewCertificate()` to `renew()`. Pass each decrypted session frame of type 3
  to `receiveCertificate()`, and save the peer's certificate in
  `savePeerCertificate` so it survives a restart. Report heartbeat evidence
  with `acknowledged()`. `RelaySession` does all of this for a pair.
- Pass the endpoint's `RelayCoreClient` as `core` in the `RelayRoutes` options.
  Two ends that were apart for more than a day can then reconnect without a new
  pairing. When a saved certificate has expired, is signed by a removed core key
  or is refused by every node, the SDK renews its own and asks the core for the
  peer's. It accepts one only if it matches the pair record and `peerKey`, then
  passes it to `savePeerCertificate`. The redeemer asks every 5 to 60 seconds
  while a pair waits. The inviter asks only after it hears from the peer.
  `onRevoked` runs once if the core refuses this endpoint as revoked, and the
  SDK then stops asking. Never show a certificate, or the lack of one, as
  presence: it does not say whether the peer is online.
- Call `routes.networkReturned()` when the network comes back or the device
  moves to another one. The SDK then dials lost nodes at once instead of after
  5 seconds, and sends unacknowledged data again as each node routes the pair.
  It does not close a connection that the system still reports as open.
- `RelaySession(routes, { record, peerCertificate, savePeerCertificate,
  staticSeed, peer, pairSecret, onData, onRestart })` adds an active pair to
  `routes` and runs its encrypted session over every node that routes it.
  `send(message)` resolves once the peer's application has the whole message.
  Data goes through the two-way node with the shortest round trip, which each
  end times from the peer's echo of a heartbeat, and moves only for a clear
  difference. With a peer older than 0.3.3 it goes through the node the peer was
  last heard on. `onData` receives the peer's chunks in order, each once. Both
  continue when the SDK replaces the session, which P does after 20 seconds
  without a frame from E. If either end restarts, the stream starts over: a
  message that was sent but not acknowledged rejects with `delivery_unknown`,
  because the peer may already have it. `onRestart` runs when the stream starts
  over. Data before it may be partly delivered, so an application that frames
  messages across chunks must reset its parser and state there. Call `close()`
  on revocation and before closing the routes. It also ends the peer's session.
- `notify(coreClient, { message, sealed, storeTtl, wake })` on the inviter's
  session prepares a notice; call the returned function to send it. While a node
  is two-way for the pair, the peer's `onData` gets `message` and the core gets
  nothing. Otherwise the core gets `sealed`, the v0 notice ciphertext, in one
  push. If the peer vanishes before it acknowledges `message`, the push follows
  15 to 20 seconds later. If the peer starts a new session after a
  restart, or you call `close()`, the push follows at once. The peer may then
  get both, so put the same notice ID in each.
- A v1 pairing uses the same `RelayRoutes`. The inviter calls `invitePeer()` as
  soon as the core issues the credential. The redeemer calls `joinInviter()`
  with the ticket and `firstSentAt` from its `redeemJoinCredential()` reply and
  the inviter's keys from the QR. Each end opens three more nodes every 10
  seconds, up to 150, and resends its last pairing message every 5 seconds.
  Pass every envelope from `onEnvelope` to `receive(nodeID, envelope)` first. It
  returns false for one that belongs to a session.
- `onPaired` gets the pair record, the peer's certificate and key, and the pair
  secret. Store them durably, then start the pair's `RelaySession`. The
  inviter keeps its pairing open so that a lost last message is sent again, and
  calls `close()` at the peer's first session handshake. `onFailed` means a new
  credential is needed. Its `handshake_unavailable` comes with the error that
  stopped this end from running the handshake at all; log it.
- `runProbe({ inviter, redeemer, onExchange, signal })` measures availability.
  It pairs two ends in one process, then exchanges a message every 10 seconds
  until `signal` aborts. Each end is its `{ store, core, key, staticSeed }`. The
  inviter must be registered at the core, and the redeemer needs new keys for
  each run. `onExchange` gets `sentAt` and `roundTripMs`, which is missing when
  no answer came within 10 seconds. Save these records and pass a month of them
  to `summarizeProbe()` for the success rate and the median and worst round trip.
  It throws `no_exchanges` without records. `runProbe` rejects when the ends
  cannot pair or the core refuses the pair, and records nothing until they do. Compare `exchanges` with the
  8,640 a full day gives to see how much of the time was measured.
- v0 pairing sends `beginPair().message1`, `replyPair().message2`, and the encrypted
  confirmation from the initiator's `finish()`. The responder's `confirm()`
  returns the verified peer static key and the activation signature.
- An active pair uses `beginSession()` and `replySession()` with both peers'
  pins. The initiator's `finish()` and responder's `session` expose the transport.
  Send the frames from `seal()` in order. `open()` returns one plaintext chunk.
  The caller supplies application message boundaries when it needs them.
- Call `close()` on abandoned attempts and when disconnecting or replacing a
  session. A transport closes on authentication failure or at its session limit.

The SDK delegates the Noise patterns and transport to
[flynn/noise v1.1.0](https://pkg.go.dev/github.com/flynn/noise@v1.1.0).
[Cure53's Turbo Tunnel review](https://cure53.de/pentest-report_turbotunnel.pdf)
covered its use in dnstt. The [upstream nonce fix](https://github.com/flynn/noise/security/advisories/GHSA-g9mp-8g3h-3c5c)
shipped in v1.0.0.

### Signed v1 core operations

Create a `RelayCoreClient` with the endpoint's Ed25519 private key, a
`RelayListStore` with the core URL, and a persistent state directory. Call
`resumePairReports(signal)` at startup with the endpoint's lifetime signal.
`reportPair(record, signal)` stores the active record before sending and
waits for the core acknowledgement. A definitive rejection clears the
pending report and rejects the submit or resume call with the core's error
code. Keep the directory across restarts.

The other operation methods prepare a request and return a send function.
For example, `const take = client.takeNotifications(); await take(signal)`
starts one drain. To retry a lost reply, call the same function again.
Calling `takeNotifications()` again starts a fresh drain. Each send returns
the HTTP status and response body. Redemption takes the v0 proof fields.

The package ships Go's `wasm_exec.js` and a Wasm build of flynn/noise and
the Go runtime as a base64 module, all under BSD-style licenses.
