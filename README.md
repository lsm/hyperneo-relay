# hyperneo-relay

The end-to-end encrypted relay protocol used by HyperNeo, with TypeScript and
Swift client SDKs. The relay forwards opaque envelopes between paired
endpoints. Pairing and sessions use Noise, so the relay never sees plaintext.

| Path | Contents |
|---|---|
| [`spec/protocol-v0.md`](spec/protocol-v0.md) | Protocol v0 specification |
| [`spec/session-acknowledgement-v1.md`](spec/session-acknowledgement-v1.md) | How sessions acknowledge and resend data |
| [`vectors/`](vectors) | Test vectors with synthetic keys |
| [`typescript/`](typescript) | TypeScript SDK (`hyperneo-relay`), attached to each GitHub release as a built tarball |
| [`swift/`](swift) and [`Package.swift`](Package.swift) | Swift SDK (`RelaySDK`); links from iOS 17 and macOS 14, relays on iOS 26 and macOS 26 |

## Install

The TypeScript SDK is not on npm. Install the tarball attached to the release,
which includes the built Noise Wasm:

```sh
npm install https://github.com/lsm/hyperneo-relay/releases/download/v0.3.8/hyperneo-relay-0.3.8.tgz
```

```swift
.package(url: "https://github.com/lsm/hyperneo-relay.git", from: "0.3.8")
```

The SDKs also implement parts of a later protocol revision (signed node lists,
routes across several relay nodes). Those APIs are not yet covered by a
published specification and may change before 1.0.

## Development

CI builds both SDKs and runs their vector and unit tests. For a release, tag
`main`, run `npm pack` in `typescript/` after `npm run build:wasm` and
`npm run build`, and attach the tarball to the GitHub release. See
[`typescript/README.md`](typescript/README.md) and
[`swift/README.md`](swift/README.md) for build steps.

## License

[Apache License 2.0](LICENSE)
