# P changes network and calls `networkReturned()`

For changes to redialing, routes or resends after a lost connection. This is what
a phone app waits for when it moves from Wi-Fi to cellular.

```sh
.claude/skills/verify/scripts/setup.sh
run=.claude/skills/verify/scripts/run.sh
$run --outage 0                                   # the new network works at once
$run --outage 2000                                # offline for 2 seconds, dials fail
$run --outage 6000 --hang-dials                   # a dial made while offline never answers
$run --late-cut 50                                # the old connections end after the app's call
$run --outage 500 --cut-bulk --from p --mb 4      # cut during an upload
$run --outage 500 --cut-bulk --from e --mb 4      # cut during a download
$run --flaps 15 --mb 0.5                          # the network keeps coming and going
```

Run each with `--e ts --p ts` and `--e swift --p swift`. Expect `PASS`, and:

- `recover` `ms` is under 500 after `--outage 2000` and in the cut transfers. With `--outage 0` and
  `--late-cut` it is under 1,200: a node is not dialed twice within a second, and
  the run's connections are younger than that. A run fails above 3,000.
- With `--hang-dials` each node has a dial waiting for an answer when the app
  calls. It is given up 2 seconds later, so `ms` is about 2,200.
- `restMs` is under 3,000: the rest of the transfer at line rate, plus what was
  lost with the connections.
- With `--flaps`, `dials` is at most one a second for each node, and one more.
