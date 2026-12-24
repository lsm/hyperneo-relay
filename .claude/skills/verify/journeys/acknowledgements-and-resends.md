# Data is acknowledged at once and resent only when lost

For changes to heartbeats, acknowledgements, resends or the choice of node. Run
each command with `--e ts --p ts` and `--e swift --p swift`; they can go side by side.

```sh
.claude/skills/verify/scripts/setup.sh
run=.claude/skills/verify/scripts/run.sh
$run --mb 8 --mbit 5 --echoes 1                 # a queue longer than 5 seconds
$run --mb 2 --mbit 1 --echoes 1                 # each chunk takes half a second to upload
$run --mb 0.5 --mbit 0.3 --echoes 1             # the first chunk uploads long after the round trip
$run --mb 4 --node-delays 300,400,350           # a round trip far above the 200 ms floor
$run --mb 2 --drop-every 20 --from p            # single chunks get lost
$run --mb 4 --stall-after 10                    # the node in use swallows most of the transfer
```

Expect `PASS` from each, and:

- `acknowledgedMs` is about 25 above `tripMs`, not 5,000.
- Without loss, `ms` is within 100 of `lineRateMs` plus the added delay, and
  `chunksSent` is at most one above `chunks`. More means that a slow upload is
  mistaken for loss.
- With `--drop-every`, `ms` is under 1,500.
- With `--stall-after`, `ms` is under 5,000 and `chunksSent` is at most a few
  above `chunks` plus `lost`.

`stalledMs` stays above 0 in the first run: the window is larger than the upload
can empty at once, so the sender waits for the upload itself.

Then run the first command against the previous release at either end, as in
`swift-two-ends.md`. The transfer must pass and take no longer than about 16,000
ms, because an older peer still acknowledges and resends every 5 seconds.
