# P reaches an E that is already online

For changes to the node handshake, routes or the session handshake. This is what
a user waits for when an app opens.

```sh
.claude/skills/verify/scripts/setup.sh
run=.claude/skills/verify/scripts/run.sh
$run --e ts --p swift --mb 1 --delay-e 40 --delay-p 60
$run --e ts --p swift --mb 1 --delay-e 40 --delay-p 60 --stale-lists   # P was closed for five minutes
$run --e ts --p swift --mb 1 --delay-e 40 --delay-p 60 --raised-floor  # P must read the node's lists first
```

Repeat all three with `--e swift --p ts`. Expect `PASS`, and `first-echo` of about
700 in the first two: two round trips to a node (120 each) and two to the peer
(200 each), plus about 70 of work. The third has to wait for the lists, which adds
120. A value near 5 seconds means that an early message got lost and was sent again.

- The node's `ready` and `routed` and E's answer often arrive in one read, so
  these runs also cover an end that must not lose what follows `ready`.
- Each end also has to work with the previous release at the other end, as in
  `swift-two-ends.md`. That saves fewer round trips: 0.3.3 at both ends takes
  about 1,180, or 1,285 with `--stale-lists`.
- The nodes leave out the TCP and TLS handshakes, which add at least two more
  round trips to a node in an app.
