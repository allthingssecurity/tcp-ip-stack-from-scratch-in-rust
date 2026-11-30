# War stories, chapter 13

## 1. Seventeen bytes that abort the io_uring book's kvring

**What happened.** Porting kvcore (the io_uring book's RESP parser and store) to rnet, I read `parse` for the
first time as a network-facing parser, the way chapter 17 will read rnet's. It does
`Vec::with_capacity(count)` with `count` taken straight from the client's `*<count>\r\n`.

**Evidence.** `results/raw/ch13-kvcore-abort.txt` (tcp4): the io_uring book's `kvring-threads`, unchanged,
answers `PING`, then gets `printf '*99999999999999\r\n' | nc ...` (17 bytes):

```
kvring-threads exit status 134
memory allocation of 2399999999999976 bytes failed
-- redis-cli -p 6390 PING
Could not connect to Redis at 127.0.0.1:6390: Connection refused
```

2,399,999,999,999,976 bytes is 99,999,999,999,999 arguments of 24 bytes (a `Vec<u8>`). Rust's global allocator
aborts the process when an allocation fails, so it is not one thread that dies but the server, for every client.
A count near `usize::MAX` would panic with "capacity overflow" instead; a bulk length near `usize::MAX` made
`start + len + 2` wrap in a release build.

**Fix (apps/kvring/src/lib.rs).** `MAX_ARGS` (1,048,576) and `MAX_BULK` (1 MiB) are checked
before anything is reserved; room is reserved for at most 16 arguments, the rest grows as arguments really
arrive; a number longer than 20 digits without CRLF is an error instead of a wait; slicing uses `get`, so a lying
length cannot panic. Test: `hostile_sizes_are_refused_not_believed`. On rnet the same 17 bytes now get
`-ERR too many arguments` and the next `PING` gets `PONG` (`ch13-run.txt`, section 6). The io_uring book itself is
not changed by this chapter; its author should know.

## 2. h2load counts a status line twice when it arrives in two reads

**What happened.** With an earlier build of chapter 9's Nagle, `h2load --h1 -n 20000 -c 10 -m 16` against rhttpd
reported `status codes: 20009 2xx` and, the next run, `20018 2xx`, for 20,000 requests, while rhttpd's own counter
said it had answered exactly 20,000 (first sighting; that terminal output was not saved through record.sh, and
chapter 9's Nagle has changed since, so the recorded evidence is the reproduction below). More 2xx answers than
requests means either a broken byte stream (rnet sending some answers twice) or a counting bug in the client.

**Evidence that the stream is intact.** `code/ch13-async/pipecheck.py` pipelines the same load and parses every
response strictly: 20,000 responses, not one byte left over, with Nagle on and off (`ch13-stall.txt`). It also
counts reads that end inside a status line: 11 and 15 in the recorded runs; in the first sighting, with the old
Nagle, 65 against 0 with Nagle off, which is what made me look at the client.

**Cause, reproduced without rnet.** `code/ch13-async/splitstatus.py` is a server on the kernel's loopback that
sends `HTTP/1.1 200 O`, waits 20 ms, then sends the rest. h2load 1.59.0 (`ch13-stall.txt`, last section):

```
cut after 14 bytes: b'HTTP/1.1 200 O'
requests: 100 total, 100 started, 100 done, 100 succeeded, 0 failed, 0 errored, 0 timeout
status codes: 200 2xx, 0 3xx, 0 4xx, 0 5xx
cut after 10 bytes: b'HTTP/1.1 2'
requests: 100 total, 100 started, 100 done, 100 succeeded, 0 failed, 0 errored, 0 timeout
status codes: 100 2xx, 0 3xx, 0 4xx, 0 5xx
```

A split inside the reason phrase counts every response twice; a split inside the status code does not. In
nghttp2 1.59.0, `htp_statuscb` (llhttp's `on_status`, called for each piece of the reason phrase) calls
`Client::on_status_code`, which does `++worker->stats.status[2]` with no guard against a second call for the same
stream (research/notes-ch13.md). Lesson for the benchmarks: read h2load's `requests: ... succeeded` line, not its
status-code line, and count on the server too.

## 3. A RefCell borrowed twice, at exit

**What happened.** The first rhttpd run ended with `thread 'main' panicked at src/exec/mod.rs:98:24: RefCell
already borrowed`, after printing its counters. The line was `net.with_stack(|s| run::report(s, net.now()))`:
`with_stack` holds the reactor's `RefCell` borrow while the closure runs, and `now()` borrowed it again. The
executor's own code never does this (no borrow is held across a poll, and none nests), but the first application
written on it did, in its last line.

**Fix.** The clock moved out of the reactor into a `Cell<Instant>` of its own, so `now()` takes no borrow and
works inside `with_stack`. `with_stack`'s comment still says not to call it from inside itself; that one cannot be
made to work with a `RefCell`, and the panic says so at once, which beats undefined behaviour.

## 4. The 40 ms stall, intermittent

Chapter 9's Nagle (on by default, Minshall's variant as in Linux: a short segment waits only while an earlier
short segment is unacknowledged) holds the last answers of a pipelined burst when the client has nothing left to
send, and the kernel's delayed ACK holds the ACK for 40 ms. One connection, 64 requests 16 deep, ten runs each
(`ch13-stall.txt`): Nagle off 1.19 to 1.40 ms every time; Nagle on 1.31 to 1.58 ms in six runs and 42.31 to 42.82
ms in four. Every stall in the capture has the same shape: the client's last 5 GETs (345 bytes), rnet's 11 earlier
answers in a 1441-byte segment, 40.343 to 40.688 ms of silence, the kernel's ACK, then the last 5 answers (655
bytes). Whether the stall happens depends on how the client's requests fall into segments, which is why it shows
up in some runs and not others. The benchmark scripts set `nagle=off` (nginx's `tcp_nodelay on`) explicitly.

## 5. The TAP's queue towards us overflows: 64 frames read, 256 written per turn

**What happened.** `code/ch13-async/txroom.sh` (written to check chapter 11's `Tx::room` fix under many
connections, with the new counter `tcp_tx_queue_full`) runs wrk with 50 connections against rhttpd's 16 KiB and
1 MiB pages. At 16 KiB nothing goes wrong: `tcp_tx_queue_full 151`, no `tx_no_room`, no retransmission. At 1 MiB
rhttpd counted `tcp_timeouts 135` (every retransmission a timeout) and wrk 20 requests over its 2 s limit, while
rnet's own queue still refused nothing (`tx_no_room` absent, `tcp_tx_queue_full 68127`).

**Evidence** (`ch13-txroom.txt`, tcp4, a fresh tap0). tap0's TX counter, the kernel sending towards rnet, went
from 0 to `dropped 92694` in the 1 MiB run, and bpftrace on `skb:kfree_skb` names every one of them:
`@full_ring[tun_net_xmit, tap0]: 92694` (reason 82, FULL_RING): the TAP's ring of `txqueuelen` (1000) frames was
full. The same run with `txqueuelen 10000`: no drop, no retransmission, no wrk timeout, the same 196 MB/s. During
the final rerun of chapters 2 to 11 the same counter grew by 23,581, most likely in chapter 11's runs of the
kernel sending to rnet at 600 to 700 Mbit/s.

**Cause.** The driver loop (`run.rs`, `RX_BATCH = 64`, used by `rnet::run` and the executor's `DevDriver`) reads at
most 64 frames per turn, then lets TCP fill the 256-frame transmit queue and writes it all. Each frame written is
received by the kernel inside our write(2), and its TCP answers about two ACKs for every five frames (586,410
ACKs, delivered plus dropped, for 1,427,588 frames). About 100 answers per turn against 64 read: the ring fills and
tun drops the rest.

**Proposed fix, not applied** (run.rs is chapter 14's code): `code/ch13-async/lead/rx-batch.patch`, RX_BATCH
256, with a README. Tested on tcp4 on a copy of rnet outside the shared tree (`lead/try-patch.sh`,
`ch13-txroom-patched.txt`): no drop in any run, no retransmission, 5 to 8% more throughput. But wrk still reported
timeouts, 14 at 16 KiB and 1 and 3 at 1 MiB, with not one retransmission on rnet's side, and `tcp_tx_queue_full`
rose to 178,271 at 16 KiB. My reading, not proven: `Stack::tcp_poll` walks the sockets in table order every turn,
so when the queue is full the first sockets fill it again and the last wait; reading more per turn makes that
happen far more often. A round-robin start in `tcp_poll` (stack/tcp.rs) would be the second half of the fix. (Status 2026-11-30: run.rs
has RX_BATCH = 256 now, and the round-robin start is in rnet too, as `code/ch16-rginx/lead/fair.patch`.)

## 6. The final rerun: what changed since the chapters were written

Every chapter's `run.sh` (2 to 13) ran on tcp4 against the rnet of 2026-11-30, in order, under `locked.sh`
(`ch13-rerun-all.txt` has the table, `ch13-rerun-chNN.txt` the outputs). Three findings beyond timing noise:

- **tap0 settings leak from one chapter to the next.** Chapters 8 (now), 11 and 12 set `gso_max_segs 1` on tap0
  (11 and 12 also `ethtool -K tap0 gso off gro off`) and only chapter 8 now puts it back. Run after them, chapter
  9's silly-window demonstration shows no runts with `sws=off` (`1448: 69, 88: 1` instead of `52: 54`), the
  kernel's sender in part 2 is still ESTABLISHED instead of FIN-WAIT-1, and chapter 10's section 6 reads 19.7 MB
  instead of 24.4. On a fresh tap0 (`gso_max_segs 65535`) both match the book (`ch13-rerun-ch09-fresh.txt`,
  `ch13-rerun-ch10-fresh.txt`). With one-segment packets the kernel's skbs are exactly one MSS, so
  `tcp_mss_split_point()` never cuts a remainder to fit rnet's window. Possible fix: tap-up.sh could reset
  `gso_max_segs 65535` (and the offloads), or chapters 11 and 12 restore them at the end as chapter 8 now does.
- **Chapter 7, part 1:** the first fixed-ISN connection met the previous round's TIME-WAIT entry 63 s after it
  began (the script waits 61 s; with HZ=1000 a 60 s timer sits in a timer-wheel level of 4.096 s granularity,
  kernel/time/timer.c), so it too took a RST and a retransmitted SYN (1.002 s instead of 0.002 s). The book's
  claim ("each connection after the first") holds for its run; the script would be safer waiting until `ss`
  shows no TIME-WAIT entry.
- **Chapter 12, part 2:** with SACK, 10 of 12 runs (`ch13-rerun-ch12.txt`, `ch13-rerun-ch12-part2.txt`) sent 5 or
  6 retransmissions in 0.073 to 0.093 s, against the book's 4 or 5 in 0.063 to 0.064. The capture of one such run
  shows why the fifth: segments 34 to 48 (counted from 0) reached the kernel with no ACK in between (its ACKs coalesced), and
  its first SACK carried only three blocks, {47..}, {45}, {43}, so segment 41, which had arrived, was never
  reported, counted lost by RFC 6675's rule and resent (the kernel answered with a D-SACK for it). Whether the
  kernel's ACKs coalesce is timing on its side; why it happens far more often now than on tcp3 I have not found.
