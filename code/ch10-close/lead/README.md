# ch10 parts 1 and 4: `win 2047` became `win 2046`

Nothing was applied. This folder holds a proposed patch (`rflow-accept-turn.patch`), the test script
(`p14.sh`), and an alternative text change for ch10-close.md.

## Cause: a race in rflow's accept turn, present in both trees

No change made between 01:16 and 08:00 UTC caused this. The tree from before that window gives the same output.
Whether the echo carries the ACK depends on how far apart the kernel's handshake ACK and its 5 data bytes reach
tap0:

- If they arrive in **separate wakeups**: rnet takes the data (PSH, `ack_due`), then rflow reads and echoes, and
  the poll sends the echo with the ACK, `win 2048`. When the FIN comes, `win 2047`. This is what the book shows.
- If they arrive in **one `dev.recv` batch**: rflow's turn sees the new connection and only accepts it
  (`Phase::Waiting`, `wake = Some(now)`). It does not read yet. The poll after that turn pays the ACK it owes as a
  bare ACK. 5 bytes are still unread, so it offers 2047 units (scale 7). The next turn reads and echoes. Receiver
  SWS avoidance keeps the right edge where it is, because 5 freed bytes are less than min(buf/2, rcv_mss). So the
  echo still offers 2047, and after the FIN the window is 2047*128 - 1, which is 2046 units.

RX_BATCH 64 to 256 has no effect here: the batch holds two frames either way.

## Evidence (tcp1, 2026-11-30, `p14.sh`, rflow built in ~/bisect/ch10ack-{old,cur,fix})

The gap is from the kernel's handshake ACK to its data, on tap0.

| tree | part 1 | part 4 |
|---|---|---|
| old: snapshot vm/tcp4/src (00:19 UTC, before the window) + today's apps | 6/6 bare ACK first, gaps 42-120 us | 5/6 bare ACK first; piggyback at 159 us |
| cur: ~/code/rnet as of the 03:30 rerun | 6/6 bare ACK first, gaps 43-129 us | 5/6 bare ACK first; piggyback at 272 us |
| fix: cur + rflow-accept-turn.patch | 8/8 piggyback, `win 2047`, gaps 55-175 us | 8/8 piggyback, gaps 50-192 us |

In the earlier captures the gap was large, and the book's own run shows both outcomes:

- Book run, `results/raw/ch10-run.txt`, tcp1 17:24 UTC. Part 1: gap 922 us, piggyback (the quoted lines). Part 4:
  gap 317 us, **bare ACK first**, and the final ACK has `win 2046` (lines 145-150).
- 01:16 rerun on tcp4. Part 1: gap 1336 us, piggyback. Part 4: gap 158 us, piggyback (rnet woke up in time).

I did not find out why the gap was about 1 ms in those runs and is about 100 us on tcp1 now. reftool.py,
lossy.sh and ch10's run.sh have not changed since 29 Nov.

## Is it a bug?

No. Both outcomes are correct:

- RFC 9293 3.8.6.3 and RFC 1122 4.2.3.2 make delayed ACK a SHOULD, bounded at 0.5 s. Acknowledging at once is
  always allowed.
- Linux does the bare-ACK version itself: in part 2 of the same book run, the kernel's echo server answers rnet's
  5 bytes with a bare ACK and then the echo (ch10-run.txt lines 58-59). This is quickack for the first data on a
  connection: `tcp_event_data_recv`, `tcp_incr_quickack`. Check that at v7.0 before citing it.
- 2046 is what RFC 9293 3.8.6.2.2 (receiver SWS avoidance) and SHLD-14 (no shrinking) give.

It is an output that cannot be reproduced reliably, not a regression. The book's quote matches its raw file. A
reader's rerun, especially on a fast VM, will mostly show `2046` and an extra bare ACK.

## Proposed fix: rflow-accept-turn.patch (recommended)

The patch changes `apps/rflow` only, not `src/tcp` or `src/stack`. On the turn that accepts the connection,
rflow runs its first `serve_turn` immediately, so data that came with the handshake ACK is read and answered
before the poll. This makes the book's output deterministic, with no text change.

Apply it with `patch -p1 -d code/rnet < code/ch10-close/lead/rflow-accept-turn.patch`. It builds, and clippy is
clean on tcp1.

After applying it:

- Rerun ch10's run.sh. In part 4 of `ch10-run.txt` the bare ACK goes away; those lines are not quoted in the text.
- Rerun ch09's run.sh and tput.sh. They also use `rflow serve`, and the first exchange of `reply 100` and
  `sink`/`slowread` can now always piggyback, or offer a full window at once. Compare their quoted lines.

## Alternative: text only (if rflow stays as it is)

Keep the quoted block, which matches its raw file. In 10.2, after "...rnet, the side that closed second, was done
when the kernel's last ACK arrived.", add:

> Run it again and you may see one more line from rnet before the echo: a bare ACK with `win 2047`, and then
> `win 2046` in the two lines above. If the kernel's 5 bytes reach tap0 within a few hundred microseconds of its
> handshake ACK, rnet reads both in one batch. On that turn rflow only accepts the connection, and the poll after
> it acknowledges the data before rflow has read it. Five unread bytes take the window down by one unit, and the
> FIN takes one more byte. Linux's echo server does the same in section 2, on purpose: it acknowledges the first
> data of a new connection at once.
