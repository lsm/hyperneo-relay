# Two ends exchange data with Swift on one or both

For changes to the Swift SDK's session, routes or frames, and for any change to
what the two SDKs send each other. An app usually runs Swift at P and
TypeScript at E.

```sh
.claude/skills/verify/scripts/setup.sh
run=.claude/skills/verify/scripts/run.sh
$run --e swift --p swift
$run --e ts --p swift
$run --e swift --p ts
$run --e ts --p swift --from p --mb 2 --drop-every 20     # Swift resends lost chunks
$run --e swift --p swift --mb 8 --mbit 5 --echoes 1       # a transfer longer than 5 seconds
```

Expect `PASS` from each, `tripMs` of about 50, and `lost` above 0 with
`--drop-every`. For a change to acknowledgements, resends or flow control, run
the last command on `main` too and compare `acknowledgedMs`, `extraBytesPct` and
`stalledMs`.

When a change alters what an end sends, or when, also run it against the previous
release, on both SDKs and at either end:

```sh
old=/another/path/outside/the/checkout     # v0.3.3 stands for the latest release
mkdir -p "$old/source" && git archive v0.3.3 | tar -x -C "$old/source"
SDK_ROOT="$old/source" VERIFY_OUT="$old" .claude/skills/verify/scripts/setup.sh
VERIFY_OUT_P="$old" $run --e ts --p swift
VERIFY_OUT_E="$old" $run --e ts --p swift
VERIFY_OUT_P="$old" $run --e swift --p ts
VERIFY_OUT_E="$old" $run --e swift --p ts
```
