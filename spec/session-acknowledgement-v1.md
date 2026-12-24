# Session acknowledgements and resends, protocol v1

This covers how the SDKs acknowledge and resend stream data from 0.3.7 on. The
rest of the v1 session layer is not published yet.

## Heartbeats

Every 5 seconds an endpoint sends a heartbeat on each routed node. It MAY send
more at any time. After it receives a data frame, it SHOULD send one within
about 20 ms through the node that brought the frame, once for all frames that
arrive in that time. This also applies to a frame it already delivered, because
the peer may have missed the acknowledgement. An early heartbeat has the same
body as any other and does not move the regular ones.

A heartbeat acknowledges every stream sequence up to the one it reports as
delivered to the application, if its current generation is the receiver's.

## Early frame

An endpoint that sends early heartbeats says so with a frame of type 6 and no
body (`06`). It sends one through a node after each echo frame (type 5). It
holds for the session that carried it. Endpoints ignore frame types that they do
not know, so older peers are not affected.

## Resends

Without an early frame from the peer, a sender resends each data frame 5 seconds
after it last sent it.

With one, the sender keeps a single timer for its oldest unacknowledged frame.
It starts when that frame was last sent or when an acknowledgement last covered
new frames, whichever is later, and runs for

```
min(5000, max(200, 3 * longest) * 2^misses) milliseconds
```

- `longest` is the longest of the node's round trip and the last three waits. A
  wait is the time that the timer had run when an acknowledgement covered the
  frame, counted only if a first copy arrived. It covers slow uploads, where
  frames queue for much longer than a round trip.
- `misses` counts the resends since an acknowledgement last covered new frames.
- With no round trip measured yet, the timer runs for 5 seconds. It also does
  while the oldest frame carries more than 1,000 bytes and none of the last three
  waits was for a frame at least half that size. A wait counts for the first
  frame that the acknowledgement covered. Small frames say nothing about how long
  a large one takes to upload.

A node forwards in order, and an early heartbeat returns through the node that
brought the data. So the copy that arrived is the last one sent through that
node with a counter up to the acknowledged one. This gives two faster signs of
loss:

- The peer reports a higher counter through a node than the oldest frame's last
  copy had there. The sender resends that frame at once.
- An acknowledgement covers only resent frames. Frames sent before those resends
  were probably lost with them, so the sender resends two for each one covered.

A resend goes through another two-way node if there is one. It keeps its stream
sequence and gets a fresh counter.

The [session vectors](../vectors/e2e-relay-v1-session-vectors.json) hold the
frame and the cases for both rules under `session_layer`.
