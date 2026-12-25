---
name: verify
description: Prove a change to the TypeScript or Swift SDK the way an app meets it, with two real SDK ends exchanging data over local relay nodes. Use before opening or merging a pull request that changes SDK behavior.
---

# Verify the SDKs

Unit tests replace the network or the clock. These journeys do not: each end of a
pair is its own process on the built SDK, connected over real WebSockets to relay
nodes on loopback, with a simulated delay and upload rate. All keys are made for
the run. Nothing needs an account, a credential or a public relay.

## Setup

- Node 26.13.1 or later and Go, for the TypeScript end and the nodes.
- macOS 26 or later with Xcode 27, for the Swift end.
- Bun, for the `compiled` end only.
- A build directory outside the checkout.

```sh
export VERIFY_OUT=/path/outside/the/checkout
.claude/skills/verify/scripts/setup.sh        # or: setup.sh ts, setup.sh swift
```

The TypeScript end installs the packed tarball. The Swift end depends on this
package and downloads the released Noise library, as an app does. Run setup again
after any change to an SDK or to these scripts.

## Run

Pick the files in `journeys/` that match the change and follow them. All of them use:

```sh
.claude/skills/verify/scripts/run.sh --e ts --p swift
```

| Option | Meaning | Default |
|---|---|---|
| `--e`, `--p` | SDK of the inviter E and the redeemer P: `ts`, `swift` or `compiled` | `ts` |
| `--from` | End that sends the bulk data | `e` |
| `--mb`, `--window-mib` | Bulk size, and how much may be unacknowledged | `4`, `4` |
| `--mbit` | Upload rate of each end | `20` |
| `--delay-e`, `--delay-p` | One-way delay from that end to the nodes, in ms | `10`, `15` |
| `--node-delays` | More one-way delay per node, in ms. Its length is the number of nodes | `0,0,0` |
| `--drop-every` | Lose every nth full data chunk | `0` (none) |
| `--stale-lists` | P starts with a node list from five minutes ago | off |
| `--raised-floor` | P's renewed certificate needs a newer revocation list than P holds | off |
| `--stall-after` | The first node to get this many chunks then forwards nothing but stays connected | `0` (none) |
| `--echoes` | One-byte round trips to time | `3` |
| `--outage` | After the echoes, cut P off for this many ms, then call `networkReturned()` and time the next echo | none |
| `--hang-dials` | While P is off, its dials get no answer instead of failing | off |
| `--late-cut` | Call `networkReturned()` first, and cut P's connections this many ms later | none |
| `--cut-bulk` | Also cut P off a third of the way into the transfer | off |
| `--flaps` | Cut P off and restore it this many times, 200 ms each, then count its dials | `0` |

A run ends with `PASS` and exit code 0, or `FAIL`, the problems and exit code 1.
It fails when bytes are missing or out of order, a node or an end refuses
something, or it takes over 60 seconds. With `--outage`, `--late-cut` or
`--flaps` it also fails when the next echo takes over 3 seconds. Other timings
are printed, not judged.
Runs can go side by side.

- `tripMs` is an echo's round trip; `acknowledgedMs` is how long `send` took to return.
- `chunks`, `chunksSent` and `lost` count full chunks, not a shorter last one.
- `chunksSent` above `chunks` plus `lost` means chunks were resent without need.
- `stalledMs` is how long the sender waited on a full window.
- `first-echo` runs from P's start, with E already connected, to the first answer. It covers P's connection
  and the session handshake.

## Limits

The nodes have no TLS, pending pairing, certificate renewal or core requests, so
these runs do not prove changes to those. They run on macOS only, not on a phone.

## Afterwards

Put the commands and result lines you relied on in the pull request, without
local paths. Delete `VERIFY_OUT`. When a change adds behavior that no journey
covers, add a journey file for it.
