# Two TypeScript ends exchange data

For changes to the TypeScript SDK's session, routes, frames or packaging.

```sh
.claude/skills/verify/scripts/setup.sh ts
run=.claude/skills/verify/scripts/run.sh
$run                                     # small messages and 4 MB from E
$run --from p --mb 2 --drop-every 20     # lost chunks arrive after a resend
$run --node-delays 100,0,40 --mb 1       # the fastest node carries the data
$run --mb 8 --mbit 5 --echoes 1          # a transfer longer than 5 seconds
```

Expect `PASS` from each. Then check:

- `tripMs` is about 50: twice the sum of both delays. With `--node-delays 100,0,40`
  it stays there, because the pair uses the node with no added delay.
- In the first run `ms` is close to `lineRateMs`.
- With `--drop-every 20`, `lost` is above 0 and all bytes still arrive.

For a change to acknowledgements, resends or flow control, run the last command
on `main` too and compare `acknowledgedMs`, `extraBytesPct` and `stalledMs`.
