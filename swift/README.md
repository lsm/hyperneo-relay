# RelaySDK (Swift)

Swift SDK for the HyperNeo end-to-end encrypted relay protocol. Apps from
iOS 17 and macOS 14 can link it. The relay itself needs iOS 26 or macOS 26,
for system ML-DSA-65 and TLS hybrid key exchange: before that, every core object
is refused with `RelayCoreError.unsupportedSystem`, so check availability before
offering the relay.

Add the package with Swift Package Manager:

```swift
.package(url: "https://github.com/lsm/hyperneo-relay.git", from: "0.3.8")
```

and depend on the `RelaySDK` product. The Noise bridge ships as a prebuilt
XCFramework attached to each GitHub release.

To build from source, run `sh swift/build-noise.sh` with the Rust toolchain,
the `aarch64-apple-ios` and `aarch64-apple-ios-sim` targets and Xcode 26 or
newer, then `RELAY_NOISE_LOCAL=1 RELAY_SDK_TESTS=1 swift test` from the repository
root. The tests need iOS 26 and macOS 26 APIs, and `RELAY_SDK_TESTS=1` raises the
package floor to those systems. The
generated simulator slice targets Apple silicon.

Call `verifyCoreObject(domain:signed:now:)` on every core-signed v1 object
(certificate, pending ticket, node list, revocation list). It returns the body
only when the Ed25519 and ML-DSA-65 signatures both verify under one key in
`embeddedCoreKeys`, and the time is within the object's validity plus 300
seconds of skew. It throws `RelayCoreError`. ML-DSA-65 uses the system
CryptoKit. The embedded set holds the production
core key.

Use one `RelayListStore(directory:)` per cache directory. Feed it signed bytes
through `updateNodes` and `updateRevocations`; each returns whether it saved
a newer list. Use `currentNodes` for an unexpired list and `discoveryNodes`
to reach a node and verify its challenge before fetching current lists.
`revocations(for:)` throws `listsRequired` until the stored list covers the
certificate's revocation floor. `embeddedNodeList` holds the
production snapshot.

`RelaySocket.connect(to:store:certificate:signedBy:)` opens `/v1/connect` on a
`RelayNode` from the store and checks the node's signed challenge against the
stored list. It fetches lists once before authenticating when the node's are
newer, and returns the socket and proved node ID after `ready`. It throws
`RelayError.unknownNode` (also sent to the node), `RelayError.rejected` with the
node's error code, or `RelayCoreError.listsRequired`.

While connected, the SDK polls the core for signed lists every five minutes. It
asks the connected nodes when the core is unavailable and the list has less than
an hour left. Keep calling `receiveMessage()` or `receive()` on each socket: the
node's list replies are read there and not returned. Both throw once the socket
closes, including when its node leaves the list or the list expires. Release that
connection's routes and pending pairing then.

Pass the pairing's HTTPS core URL as `RelayListStore(directory:coreURL:)`. At
startup call `recoverLists()` on the store before connecting. It returns at once
when the stored list is unexpired. Otherwise it asks the saved or embedded
nodes, and after 30 seconds also the core, until one supplies a valid list or
the calling task is cancelled. Without a core URL it asks only the nodes.

`coreRequest(_:method:headers:body:)` sends a request to the core through the
listed nodes or DNS and returns its status and body. It may send the same bytes
through up to three nodes, so a request that changes anything must be one the
core can recognize as a repeat. It throws `RelayError.coreUnreachable`.

Each address has 10 seconds for TLS, then 30 seconds to answer. The request ends
once three addresses have completed TLS without answering. An address that fails
TLS does not count toward the three, so a long list of those adds 10 seconds
each. Cancel the calling task to stop sooner. With a current list, DNS comes
after three nodes: within 90 seconds, or not at all if all three completed TLS
without answering. With an expired list, DNS comes first.

Create a `RelayCoreClient(store:signedBy:directory:)` with the endpoint's
signing key and a persistent state directory for signed core operations. Use it
from the same actor as its store. Each operation method prepares a
`RelayCoreOperation`. Call `send()` on the same operation to retry a lost reply.
Calling `takeNotifications()` again starts a fresh drain. `send()` returns the
HTTP status and body. Redemption takes the v0 proof fields.

At startup, run `resumePairReports(rejected:)` in a task kept for the
endpoint's lifetime. `reportPair(_:)` saves the active record before sending and
waits for the core acknowledgement. A definitive rejection clears the saved
report and surfaces the core's error code. Keep the directory across restarts.

Call `rendezvousOrder(credentialID:nodeIDs:)` with raw 32-byte IDs from a
verified v1 node list. Use the returned order in successive retry windows
of three nodes.

For an active pair, keep one `RelayNodeSelection(credentialID:)`. Call
`select(at:from:routes:)` when any input changes or `nextCheckAt` is due. The
result names nodes to dial and routes to retain, including which have fresh
two-way evidence. Supply only acknowledgements from the current authenticated
session for actual sends through that same route.

`RelayRoutes(store:certificate:signedBy:onEnvelope:)` runs that selection over
real connections. Use one per endpoint and call `addPair` for each active pair.
It dials nodes, installs routes and sends every request again until the node
confirms it. `routes(for:)` returns the nodes to send envelopes through, and
`onEnvelope` receives them. Pass a certificate from `renewCertificate()` to
`renew(_:)`. Pass each decrypted session frame of type 3 to
`receiveCertificate(_:credentialID:)`, and save the peer's certificate in
`savePeerCertificate` so it survives a restart. Report heartbeat evidence with
`acknowledged(_:credentialID:nodeID:)`. `RelayPairSession` does all of this for
a pair. Call `close()` when done.

Pass a `RelayCoreClient` as `core` to `RelayRoutes`, and keep that client for
the routes alone. Two ends that were apart for more than a day can then
reconnect without a new pairing. When a saved certificate has expired, is signed
by a removed core key or is refused by every node, the SDK renews its own and
asks the core for the peer's. It accepts one only if it matches the pair record
and the pinned `peerKey`, then passes it to `savePeerCertificate`. The redeemer
asks every 5 to 60 seconds while a pair waits. The inviter asks only after it
hears from the peer.
`onRevoked` runs if the core refuses this endpoint as revoked, and the SDK then
stops asking. Never show a certificate, or the lack of one, as presence: it does
not say whether the peer is online.

Call `networkReturned()` when the network comes back or the device moves to
another one, such as from `NWPathMonitor`. The SDK then dials lost nodes at once
instead of after 5 seconds, and sends unacknowledged data again as each node
routes the pair. It does not close a connection that the system still reports as
open.

A new pair uses the same `RelayRoutes`. The inviter creates a `RelayInviter` as
soon as the core issues the credential, before showing the QR. The redeemer
creates a `RelayJoiner` with the ticket from its redemption, `firstSentAt` from
that `RelayCoreOperation`, and the inviter's keys and `p` from the QR. Each end
opens three more nodes every 10 seconds, up to 150, and repeats its messages until
one node has carried all four. `onPaired` gets a `RelayNewPair` with the record,
the peer's certificate and key, and the pair secret. Store it durably there and
start its `RelayPairSession`: the inviter tells the peer that it is paired only
after `onPaired` returns. `onFailed` means the user needs a new credential. Both
objects end by themselves. Call `close()` to abandon a pairing.

`RelayPairSession(routes:record:peerCertificate:savePeerCertificate:secret:pinnedTo:pairSecret:onData:onRestart:)`
adds an active pair to `routes` and runs its encrypted session over every node
that routes it. Keep a reference to it. `send(_:)` returns once the peer's
application has the whole message and its acknowledgement is back, about 20 ms
more than a round trip. With a peer older than 0.3.7 that takes up to 5 seconds.
Data goes through the two-way node with the shortest round trip, which each end
times from the peer's echo of a heartbeat, and moves only for a clear difference.
With a peer older than 0.3.3 it goes through the node the peer was last heard on.
`submit(_:done:)` queues a message behind those already queued and returns at
once, so several messages can go out in order without waiting; `done` gets what
`send(_:)` would return or throw. `onData` receives the peer's chunks in order,
each once. Both continue when the SDK replaces the session, which P does after 20
seconds without a frame from E. If either end restarts, the stream starts over: a
message that was sent but not acknowledged throws `RelayError.deliveryUnknown`,
because the peer may already have it. `onRestart` runs when the stream starts
over. Data before it may be partly delivered, so an application that frames
messages across chunks must reset its parser and state there. Call `close()` on
revocation and before closing the routes. It also ends the peer's session.

`notify(_:through:)` on the inviter's session prepares a `RelayNotice`. Call
`send()` on the returned operation, and again after `coreUnreachable`. While a
node is two-way for the pair, the peer's `onData` gets `message`, the core gets
nothing and `send()` returns nil. Otherwise the core gets `sealed`, the v0 notice
ciphertext, in one push. If the peer vanishes before it acknowledges `message`,
the push follows 15 to 20 seconds later. If the peer starts a new session after a
restart, or you call `close()`, the push follows at once. The peer may then get
both, so put the same notice ID in each.

To reach a test relay on loopback, set `nodeURL` on a `RelayDialing` and trust
its throwaway certificate with `RelayDialing(trusting:)`, then pass it to
`RelayRoutes(store:certificate:signedBy:core:onRevoked:dialing:onEnvelope:)` or set
`RelayCoreClient.dialing`. Never do either in a release build.

For v0, `RelaySocket.connect(to:signedBy:)` signs the relay's challenge and
returns after readiness.
Use `RelayEnvelope` to frame messages and validate the expected peer, local
endpoint and kind before passing a payload to `RelayHandshake` or
`RelaySession`.

In pairing mode P sends `confirmation` after reading message 2.
E calls `accept` with the pending P signature to get P's verified pin and
its own activation signature. The caller persists the pin and exchanges the
activation record with the relay.

For an active pair, both peers compare the Noise static key against the
stored pin through `session(pinnedTo:)`. Send the output from `seal` in order.
`open` returns one plaintext chunk. The caller owns application boundaries
and closes the session on disconnect, close, local revocation or replacement.

The SDK uses CryptoKit for signatures and endpoint IDs, and snow for Noise.
The tests replay the vectors in `vectors/` and check the WebSocket challenge
exchange against a loopback server.
