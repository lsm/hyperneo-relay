# Connecting with fewer round trips, protocol v1

This covers what an endpoint may send before it has an answer. The rest of the
v1 connection and session layers is not published yet.

- **Lists.** A client whose node list is valid, and whose revocation list meets
  its certificate's revocation floor, need not wait for newer ones before it
  authenticates. It sends `get_lists` and then `authenticate`. After `ready` it
  MUST check that the newest list it holds still names the node with the key that
  signed the challenge, and otherwise close the connection.
- **Route and message 1.** A node handles the messages of one connection in
  order and closes the connection if it refuses `authenticate`. So a client MAY
  send `route`, and then P its first session handshake message, right behind
  `authenticate`. It MUST be ready for answers right behind `ready`, and MUST
  repeat what the node does not confirm. A node that closes with messages unread
  can lose its error, so after such a close the client dials once more without
  them.
- **E's offer.** P sends no data before it has E's stream generation. E MAY send
  a heartbeat under the new keys right behind message 2, once per node. The
  session stays provisional: E MUST NOT send anything else on it, or replace its
  live session, before a frame from P authenticates under the new keys. E MUST
  NOT send this heartbeat while its live session has yet to settle its
  generation, because the offer could then change.

Peers and nodes that do none of this are not affected. Each message is one that
they already accept at that point.
