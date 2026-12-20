# hyperneo-relay

The end-to-end encrypted relay protocol used by HyperNeo, with TypeScript and
Swift client SDKs. The relay forwards opaque envelopes between paired
endpoints. Pairing and sessions use Noise, so the relay never sees plaintext.

| Path | Contents |
|---|---|
| [`spec/protocol-v0.md`](spec/protocol-v0.md) | Protocol v0 specification |
| [`vectors/`](vectors) | Test vectors with synthetic keys |
| [`typescript/`](typescript) | TypeScript SDK, published to npm as [`hyperneo-relay`](https://www.npmjs.com/package/hyperneo-relay) |
| [`swift/`](swift) and [`Package.swift`](Package.swift) | Swift SDK (`RelaySDK`); links from iOS 17 and macOS 14, relays on iOS 26 and macOS 26 |

## Install

```sh
npm install hyperneo-relay
```

```swift
.package(url: "https://github.com/lsm/hyperneo-relay.git", from: "0.2.0")
```

The SDKs also implement parts of a later protocol revision (signed node lists,
routes across several relay nodes). Those APIs are not yet covered by a
published specification and may change before 1.0.

## Development

CI builds both SDKs and runs their vector and unit tests. See
[`typescript/README.md`](typescript/README.md) and
[`swift/README.md`](swift/README.md) for build steps.

## License

[Apache License 2.0](LICENSE)
