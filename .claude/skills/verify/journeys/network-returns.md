# P changes network and calls `networkReturned()`

For changes to redialing, routes or resends after a lost connection. This is what
a phone app waits for when it moves from Wi-Fi to cellular.

```sh
.claude/skills/verify/scripts/setup.sh
run=.claude/skills/verify/scripts/run.sh
$run --outage 0                                   # the new network works at once
$run --outage 2000                                # offline for 2 seconds, dials fail
$run --outage 3000 --hang-dials                   # dials made while offline never answer
$run --late-cut 50                                # the old connections end after the app's call
$run --outage 500 --cut-bulk --from p --mb 4      # cut during an upload
$run --outage 500 --cut-bulk --from e --mb 4      # cut during a download
```

Run each with `--e ts --p ts` and `--e swift --p swift`. Expect `PASS`, and:

- `recover` `ms` is under 500, and under 2,500 with `--hang-dials`, which waits
  2 seconds before it gives up on a dial. A run fails above 3,000.
- `restMs` of the upload is about its remaining line-rate time plus 500. That of
  the download can be 5,000 more, because the other end heard of no new network
  and resends on its own timer.
