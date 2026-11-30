# War stories, chapter 16 (rginx), phase 1

Lab: tcp4 (e2-standard-2, kernel 7.0.0-1018-gcp), rginx on rnet over tap0, 2026-11-30.

## 1. One second for the first /kv/ request: a fixed seed meets a connection the kernel still holds

**What happened.** In the first correctness run, h2load with 10 connections and 16 pipelined requests for
`/kv/greeting` finished in 1.03 s (19,494 requests/s), while the same load on a static file took 69 ms. One
connection alone: 2,000 requests in 1.03 s. The later, longer wrk run on `/kv/` was fine.

**Evidence.** `ch16-stale-upstream.txt` and `.pcap` (the reproduction, `stale.sh`). rginx with `--seed 1`
serves one `/kv/` request and is killed with `kill -9`; the kernel's side still lists the connection:

```
-- ss -tn state established sport = :6379 (the kernel's side)
0      0      10.0.0.1:6379 10.0.0.2:56537
-- rginx --seed 1 again, the same request
200,1.002204s
200,0.000553s
```

The capture of the second rginx's first upstream connection:

```
1796002858.795293 IP 10.0.0.2.56537 > 10.0.0.1.6379: Flags [S], seq 689153729, ...
1796002858.795314 IP 10.0.0.1.6379 > 10.0.0.2.56537: Flags [.], ack 689153604, win 64, ...
1796002858.795328 IP 10.0.0.2.56537 > 10.0.0.1.6379: Flags [R], seq 689153604, win 0, length 0
1796002859.796467 IP 10.0.0.2.56537 > 10.0.0.1.6379: Flags [S], seq 689153729, ...
1796002859.796508 IP 10.0.0.1.6379 > 10.0.0.2.56537: Flags [S.], seq 1282386209, ack 689153730, ...
```

With a random seed the same request takes 0.88 ms (last line of the file).

**Cause (proved by the capture).** The seed fixes rnet's ephemeral port sequence (`Tcp::ports` is seeded
from it), so every rginx started with `--seed 1` opens its first upstream connection from port 56537. A process
killed without closing leaves the kernel's end ESTABLISHED (kvring-k's thread is still blocked in read). A SYN
for an established 4-tuple gets a challenge ACK from Linux (RFC 5961 4, RFC 9293 3.10.7.4), carrying the old
connection's sequence numbers; rnet, in SYN-SENT, answers an ACK that does not acknowledge its SYN with a RST
whose sequence number is that ACK (RFC 9293 3.10.7.3), which is exactly the kernel's RCV.NXT, so the RST is
accepted and the stale connection dies. Nothing answers the first SYN, and rnet sends it again after its
initial RTO, 1 s (RFC 6298 2.1). The wait is the same for any client whose port collides with a half-dead
connection; the fixed seed made it happen every time. The scripts now start rginx without `--seed`.

## 2. TIME-WAIT fills rnet's socket table, and then every turn walks it

**What happened.** `churn.sh`: wrk with `Connection: close` (every request a new connection, 10 at a time)
against rginx. With rnet's default table of 1,024 TCP sockets: 1,023 requests in 10 s, then nothing.

**Evidence.** `ch16-churn.txt` (`churn.sh 10 1024 65536`):

```
== rginx, max_sockets 1024: wrk -t2 -c10 -d10s, Connection: close
  1023 requests in 10.02s, 214.79KB read
Requests/sec:    102.07
rginx: sockets at exit: LISTEN 1, TIME-WAIT 1023
  tcp_passive_opens           1024
  tcp_listen_drops              70
== rginx, max_sockets 65536: wrk -t2 -c10 -d10s, Connection: close
     50%    3.12ms
  22014 requests in 10.01s, 4.51MB read
Requests/sec:   2199.42
rginx: sockets at exit: LISTEN 1, TIME-WAIT 11708
executor: turns 6720 waits 23 polls 50581 io_wakes 28554 timer_wakes 1 spawned 22025
  tcp_tw_reused              10306
```

The server closes first (RFC 9112 9.6 says it must, after a response with `close`), so each connection leaves a
TIME-WAIT socket on rnet's side for 60 s, and rnet keeps TIME-WAIT in its one socket table. At 1,024 the table is
full of them, and every new SYN is dropped (`tcp_listen_drops`) until one expires. Linux keeps TIME-WAIT out of
its socket table, in `inet_timewait_sock` entries of their own, and caps them at `net.ipv4.tcp_max_tw_buckets`
(32,768 on these VMs); past the cap, `inet_twsk_alloc()` returns NULL and `tcp_time_wait()` closes the socket
without TIME-WAIT (counter TCPTimeWaitOverflow) instead of refusing new connections (net/ipv4/tcp_minisocks.c,
net/ipv4/inet_timewait_sock.c at v7.0).

With room for 65,536 sockets, the table holds 12,000 to 13,000 TIME-WAIT entries in steady state (the client's
kernel reuses its ports and rnet's `tw_reuse` takes over the old entries) and rginx does 2,199 connections/s at
a median of 3.1 ms (2,259 to 2,321 in the three dry-run rounds, `ch16-bench-tap-summary.txt`). nginx on the
kernel's stack, same VM, same load: 10,606 to 10,677.
perf on rginx in the middle of a 20 s run (`ch16-churn-perf.txt`) shows where the time goes: about 85% of
rginx's samples are rnet visiting every socket, every turn (`tcp_after` 17.7%, the `tcp_poll` loop 13.9%,
`output_ready` 11.5%, `poll_at` 11.4%, `next_segment` 9.1%), counting a listener's children by scanning the
whole table for each SYN (`tcp_listen_input` 8.7%) and finding a free slot by scanning (`Slab::insert` 3.5%).
10,352 executor turns in 20 s: 2 ms a turn.

**Fix, applied on 2026-11-30** (it was first proposed as a patch because stack/tcp.rs and tcp/ were
chapter 17's code): `code/ch16-rginx/lead/`, `churn.patch` with a README; the applied version also keeps two kinds of
socket out of the idle skip: a closed one nobody holds, so it is still freed, and one whose next output pass would
arm the persist timer (chapter 18's seeds found that hang: warstories-ch18.md, story 10). An O(1) slab, a per-listener child count, and `tcp_poll` skipping sockets with no
due timer and nothing to send. On a copy of rnet outside the shared tree every test passes and the churn load
gives 3,413 connections/s at p50 2.18 ms (`ch16-churn-patched.txt`): about +50%, a third of nginx. What is left is
`tcp_poll` and `tcp_poll_at` still visiting every socket each turn; the README describes the structural fix (a
deadline queue, a ready list, TIME-WAIT in a small table of its own with a cap, as Linux has it). smoltcp has
rnet's shape here: its `Interface::poll` walks every socket in the `SocketSet`, which suits the socket counts of
the embedded systems it was written for.

rginx itself now takes `--max-sockets`; any server on rnet that accepts many short connections must raise the
table, as nginx raises `worker_connections` from its default of 512.

## 3. Half a second, then a second, with nothing lost: the poll loop serves sockets in table order

**What happened.** In the dry run (`ch16-bench-tap-summary.txt`), 50 connections fetching the 16 KiB file from
rginx on tap0 had a median of 1.65 ms and a p99 of 0.61 to 0.80 s; the 1 MiB file a p99 of 0.43 to 0.57 s,
and wrk counted 1 to 3 timeouts (2 s) per round. nginx on the same VM: p99 2.4 to 3.8 ms and 34 to 36 ms. rnet
retransmitted nothing in those runs, and `tcp_tx_queue_full` was 589,778 in the first.

**Evidence that nothing was lost.** `ch16-fair-patched.txt` (`lead/try-fair.sh`, `bigfiles.sh`: 50
connections, 10 s per file, three rounds): no `tcp_retransmits` or `tcp_timeouts` line in any rginx output,
tap0's TX drop counter unchanged at 388 across all six runs (left over from earlier chapters' runs), wrk
read and write errors 0. Only `timeout` (an answer over 2 s) and the tail. Unpatched, the three rounds:

```
16k: p50 1697 p99 1090426 p999 1383937 us, timeout 0
16k: p50 1614 p99 1393684 p999 1610576 us, timeout 27
16k: p50 1603 p99 1332473 p999 1582925 us, timeout 22
```

**Cause (proved by the fix).** Each turn of the executor ends with `Stack::poll`, whose `tcp_poll` visits
the sockets in table order, and each socket sends until the device's queue (256 frames for the TAP) is
full (chapter 11's `Tx::room`). With 50 connections all holding more data than the queue takes, the first
sockets in the table fill it every turn and the ones after them send only what the ACKs arriving for them let
through on the receive path: the same few connections wait, turn after turn. chapter 13 suspected
this from wrk timeouts with no retransmissions in `txroom.sh` (warstories-ch13.md, story 5). `lead/fair.patch`
(on top of `churn.patch`) starts each walk at the first socket that found the queue full last time. Same
rounds, patched:

```
16k: p50 3699 p99 5361 p999 8999 us, rps 12829
16k: p50 3693 p99 4472 p999 4839 us, rps 13054
16k: p50 3719 p99 4518 p999 4735 us, rps 12928
1m:  p50 214628 p99 419348 p999 592801 us (unpatched p99 297481 to 920053, timeouts 2, 0, 9)
```

p99 falls from over a second to 4.5 to 5.4 ms, the timeouts go, the throughput stays (10,823 to 13,388
unpatched, 12,829 to 13,054 patched). The median rises from 1.6 to 3.7 ms, and that is what fairness looks
like: 50 connections sharing 13,000 responses a second wait 50 / 13,000 = 3.8 ms each on average; before, most
waited less and a few waited seconds. The 1 MiB median, 215 ms, is likewise 50 MiB over the 233 MB/s rnet gets
through the TAP. Every rnet test passes on the patched copy. Applied to rnet on 2026-11-30, after
`churn.patch` (`code/ch16-rginx/lead/README`).

## 4. Phase 1.5: TIME-WAIT in a table of its own, and a poll that visits only what is due

`churn.patch` and `fair.patch` went in (with the persist-timer correction of warstories-ch18.md story
10), followed by the structural fix the lead/ README described. Done in rnet (2026-11-30):

- `tcp/timewait.rs`: a connection in TIME-WAIT that the application has let go of, and that owes no segment, is
  swapped for a `TimeWait` of SND.NXT, RCV.NXT, the last window, its timestamps and a deadline, kept by four-tuple,
  with its own input function after Linux's `tcp_timewait_state_process()` (net/ipv4/tcp_minisocks.c at v7.0): a
  FIN again is ACKed and restarts the 60 s, PAWS and out-of-window segments get a rate-limited ACK, an exact RST
  closes it (or not, with `rfc1337`), RFC 5961's challenge ACK for other RSTs and SYNs in the window, RFC 6191 reuse
  for a new SYN (`tw_reuse`). Past `max_time_wait` (32768, Linux's tcp_max_tw_buckets on these VMs) a connection
  closes without TIME-WAIT (`tcp_tw_overflow`, Linux's TCPTimeWaitOverflow from `inet_twsk_alloc()` failing in
  net/ipv4/inet_timewait_sock.c). Deadlines in a BTreeSet; expiry pops the first entries.
- `stack/tcp.rs`: a ready set (sockets with something to send, a state change to report, an ISS to choose) and
  an index of every socket's next deadline, kept current after every receive, poll visit and socket call;
  `tcp_poll` visits the ready ones (starting where the queue filled last time, `fair.patch`'s rule) and the due
  ones, `tcp_poll_at` reads the first deadline.

Evidence it works and changed nothing else: `check.sh` green (`ch16-check.txt`), `tests/tcp16.rs` (50 connections
through a 4-socket table, the cap, the timestamp on a re-ACKed FIN), rsim 40,000 seeds all passed with 5,678,082
frames against an earlier run's 5,678,081 (`ch16-sim.txt`), ch18's ignored tests passed, chapter 10's run.sh with
every quoted TIME-WAIT behaviour (`ch10-rerun-final.txt`) and chapter 9's (`ch09-rerun-final.txt`).

On TAP (tcp4, same harness and loads as phase 1, `ch16-bench-tap2-summary.txt`, `ch16-churn-tw.txt`):

| | phase 1 | applied patches (churn + fair) | TIME-WAIT table + deadlines |
|---|---|---|---|
| churn, connections/s | 2,293 | 3,413 | 17,432 (nginx 10,754) |
| churn p50 | 2.67 ms | 2.18 ms | 0.33 ms |
| max_sockets 1024, churn | 102 | 102 | 17,514 |
| 16 KiB, 50 conn.: p99 / p999 | 757 ms / 1.15 s | 4.5-5.4 ms / 4.7-9.0 ms | 5.2 ms / 7.1 ms |

rsim's wall time on tcp4 was 150 s and 98 s for the two 20,000-seed halves in the first run, against 56 s and
45 s for an earlier run on tcp1; the final run on the same tcp4, same code, took 69.5 s and 82.8 s
(`ch16-sim.txt`), so most of it is the machine of the moment. perf on rsim puts the new scheduling at about 9% of
its samples (`tcp_schedule` 6.9%, the BTree operations about 2%).

## 5. Phase 2: megabytes that wait for each other, and two one-second timeouts

**What happened.** In the measuring runs, 200 responses of 1 MiB a second (wrk2, 16 threads, 50 connections) had a
median of 17.4 ms on one rginx lane against 1.75 ms for nginx's one worker (`ch16-bench-c3-1-summary.txt`), while
one megabyte over a kept connection takes 1.1 to 1.2 ms from either (`ch16-rate1m-*-client.txt`, curl).

**Evidence.** `rate1m.sh` with three client shapes, one server at a time on the C3 (`ch16-rate1m-nginx-*.txt`,
`ch16-rate1m-rginx-xsk-*.txt`): p50 1.50, 1.47, 1.64 ms for nginx and 1.80, 6.52, 16.23 ms for rginx with 1 thread
and 50 connections, 16 threads and 16 connections, 16 threads and 50 connections.

**Cause.** wrk2's threads start together and send together, so with 16 threads several megabytes are requested
at the same moment. One rnet lane writes and checksums every segment on one core, 8 to 9 Gbit/s, and the transfers
queue behind each other; nginx gives each megabyte to the kernel and the NIC (sendfile, TSO) in 64 KiB pieces. With
one thread the requests rarely overlap and the two servers are within 0.3 ms. With four lanes the bursts spread over
four cores: median 2.8 ms in the phase 2 runs.

The 16-thread, 50-connection run also had a p999 of 594 ms and a maximum of 1.02 s. The server's counters
(`ch16-rate1m-rginx-xsk-server.txt`): `tcp_retransmits 178`, `tcp_timeouts 2`. Two retransmission timeouts at rnet's
minimum RTO of 1 s (RFC 6298 2.4; Linux's floor is 200 ms) are those outliers. Where the 178 segments were lost (the
client's receive queue or the network) I did not record; the phase 2 megabyte runs, with the same load, had
no timeout (p999 23 ms at most).

## 6. The deadline index cost a third of a microsecond per request

**What happened.** A rerun of chapter 15's one-queue wrk row (400 connections, one request at a time) on the
rnet that chapter 16 left behind gave 506,000 to 508,000 requests/s at 1.98 to 1.99 µs of server CPU each, against
656,020 and 1.54 µs when chapter 15 measured it; nginx was unchanged at about 205,000
(`results/verify/ch15-v-d-c3-scaling-summary.txt`). Pipelined loads still matched the book: they amortise anything
paid per segment over 16 requests.

**Evidence.** perf (cpu-clock samples, the C3 has no hardware counters) on the one-queue run put
`Stack::tcp_schedule` at 7.5% of the core and the `BTreeMap<(Instant, Handle)>` insert and remove at 5.4%
(`results/verify/ch15-v-d-c3-perf-1q.txt`). To count instead of sample, `tests/sched.rs` runs a closed loop of
20,000 requests between two stacks in virtual time and counts what the server's scheduling does per request
(`code/ch16-rginx/sched-cost.sh`, `ch16-final-sched-before.txt` and `ch16-final-sched-after.txt`):

| per request, server side | phase 1.5 (story 4) | now |
|---|---|---|
| `tcp_schedule` calls | 3.94 to 4.00 | 3.94 to 4.00 |
| timer index operations | 1.98 to 2.00 | 0.000 |
| ready set operations | 3.94 to 4.00 (BTreeSet) | 0.98 to 1.00 (a Vec push) |
| instructions in `tcp_schedule`, `tcp_poll` and BTree code, both stacks | 1,932 / 2,834 / 3,759 | 578 / 579 / 591 |
| instructions per request, whole simulation | 23,375 / 22,072 / 23,528 | 20,771 / 18,300 / 18,712 |

(1, 50 and 400 connections; instructions counted by cachegrind.)

**Cause.** Every request moves its socket's deadline twice: the request ACKs the last answer, which stops the RTO,
and the answer starts it again, 1 s later than before. The index kept each socket filed under its exact next
deadline, so each move was a remove and an insert in a BTreeSet, and every `tcp_schedule` call also inserted into
or removed from the ready set, another tree, after computing `output_ready` again.

**Fix.** Three changes in `stack/tcp.rs`, no change to what goes on the wire:

- The index entry may be early, never late. A deadline that moves later, or goes away, leaves the entry where it
  is; when the entry comes up, `tcp_poll` files the socket under its real deadline (or drops the entry), about once
  per RTO per busy connection. Only a deadline earlier than the entry costs an index operation. `poll_at` may
  therefore be early, and a poll at that time finds nothing to do. (A first try kept `poll_at` exact by tidying the
  front of the index after every poll; with every connection active, the front is always stale, and it cost the
  same two operations per request.)
- The ready set is a `Vec` and a flag in the socket (`queued`): a socket goes in once, in the order it became
  ready, and leaves when the poll visits it. A socket closed meanwhile leaves a stale handle that the poll skips.
- A socket already queued is not examined again: the poll will look at it anyway.

The fairness rule of story 3 stays, in queue form: the sockets that find the device's queue full go first on the
next turn, ahead of those that filled it (`rotate_left`).

**Evidence that nothing else changed.** `check.sh` green; rsim 40,000 seeds all pass with 5,678,082 and 5,682,650
frames, the same counts as before the change, and the same virtual time (`ch16-final-sim.txt`); chapter 18's ignored
tests pass; chapter 10's run.sh shows every quoted TIME-WAIT behaviour (`ch16-final-ch10-run.txt`; its section 8 took
one second longer to connect, a first SYN lost while ARP resolved, as in chapter 19's list); `churn.sh` gives 21,292
connections/s with the default 1,024 sockets and 21,639 with 65,536 (`ch16-final-churn.txt`, against 17,514 and 17,432
in `ch16-churn-tw.txt`); `bigfiles.sh` three times: 16 KiB p99 4.0 to 4.2 ms, p999 4.4 to 4.6 ms, no retransmission
(`ch16-final-bigfiles.txt`).

**On TAP** (tcp4, `sched-tap.sh`, `ch16-final-sched-tap.txt`) the saving is in the noise of the TAP's system calls:
wrk -c50 gives 107,874 to 109,038 requests/s before and 107,142 to 111,167 after, at 18.3 to 18.5 and 18.0 to 18.6 µs
of the VM's CPU per request; wrk -c400 84,724 to 85,416 before and 86,853 to 88,201 after (22.5 against 22.1 to 22.5
µs). cachegrind on rhttpd itself: 14,282 instructions per request before, 12,378 after (user space only).

**On the C3** (chapter 15's wrk rows on the final rnet, `ch15-final-scaling-summary.txt`): one queue 631,512
requests/s (548,140 to 638,127) at 1.59 µs, against the rerun's 506,000 to 508,000 at 1.98 µs and chapter 15's
first 656,020 at 1.54 µs.

**A side effect in rsim.** rsim executes 20% fewer instructions with the change (cachegrind on seeds 1..300), and
any range of 2,000 seeds runs 10 to 17% faster, yet one run of seeds 1..20000 takes 62 s against 56 s before
(`ch16-final-rsim-timing.txt`, `ch16-final-rsim-interleaved.txt`). `/usr/bin/time` shows why
(`ch16-final-rsim-faults.txt`): user time fell from 50.6 to 43.1 s, system time rose from 5.3 to 19.1 s, with 9.5
million minor page faults against 2.6 million. rsim creates and drops two stacks per seed, each with its socket
buffers; in the long run before the change, glibc's heap ended up keeping those pages, and after it, it gives them
back and faults them in again. Allocation order, not scheduling: a server keeps its stack for its whole life.

Chapter 16's own one-core rows on the final rnet (`ch16-bench-final-1-summary.txt`, fresh C3 pair, three rounds):
small 535,076 requests/s at 1.88 µs (first round, exact index: 445,439 at 2.26 µs), pipe 1,334,382 at 0.76 µs
(1,281,411 at 0.78), churn 131,646 connections/s at 7.6 µs (118,379 at 8.5). Four lanes of churn reached 254,921
(`ch16-bench-final-4-summary.txt`), where the first round stopped at 208,000 from two lanes on. No AF_XDP run
retransmitted. The four-lane runs needed `EXTRA=60` in `mac-bench.sh`: with four queues gve's reset at XDP attach
delays the client's first answer, the server's fixed run time ended before the client's last two loads, and h2load
waited for ever on connections that were gone (the first attempt's files were discarded).
