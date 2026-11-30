# War stories, chapter 14 (AF_XDP)

Lab: server tcp-n2 (n2-standard-2, gVNIC `queue-count=2`, `ethtool -L ens4 rx 1 tx 1`, alias 10.128.0.46) and
tcp2 (e2-standard-2, virtio_net, alias 10.128.0.47 for the copy-mode runs), kernel 7.0.0-1018-gcp, 2026-11-29.

## 1. "fill ring has no room": the kernel's consumer index runs late (a bug in rnet, found by the kernel)

What happened: the first copy-mode benchmark on tcp2 (virtio, generic XDP) stopped in the middle of the window-32
runs. recho exited with `recho: xsk: fill ring has no room`; the client saw 736 lost in run 1 of window 32, then
`sent 800 received 0` for the next four runs (the server was gone).

Evidence: `ch14-fillring-bug-server.txt` (xsk counters at the moment of the error: `fill_ring_now 2020`, the RX ring
then held the rest of the 2048 receive frames), `ch14-fillring-bug-client.txt`.

Cause (proved in the source): `XskRx::recv_with` checked that the fill ring had a free slot for every frame it had
just taken off the RX ring, and returned an error otherwise, on the theory that 2048 receive frames and a 2048-slot
fill ring can never overflow. They can. The kernel consumes the fill ring through a private `cached_cons` and writes
the shared consumer index only now and then: `xskq_cons_release()` is `q->cached_cons++` and nothing else, with the
comment "only update local state here. Reflect this to global state when we get new entries from the ring in
xskq_cons_get_entries() and whenever Rx or Tx processing are completed in the NAPI loop" (net/xdp/xsk_queue.h at
v7.0, lines 355-362; `__xskq_cons_release` does the `smp_store_release(&q->ring->consumer, ...)`). So user space
can hold frames the kernel has already taken out of the fill ring while the ring still shows them as unconsumed.
libxdp's sample (xdpsock) loops on `xsk_ring_prod__reserve` for the same reason.

Fix (dev/xsk.rs): the fill and TX rings (the two we produce on) have room for all 4096 frames, twice what they ever
carry; frames that still find no slot wait in `XskRx::spare` and go back on the next call (`fill_deferred`
counter). The reruns (`ch14-bench-copy-tcp2*.txt` and every later file) show `fill_deferred` 0 and no errors.

## 2. A flow on the wrong queue: RSS on virtio_net (two queues, one socket)

What happened: in the same first run, window-1 runs 1 and 3 got `sent 25 received 0` while runs 2, 4 and 5 got
16,000 to 19,000 replies each. The XDP program counted `passed, no socket 50`.

Evidence: `ch14-fillring-bug-client.txt`, `ch14-fillring-bug-server.txt`; the e2's NIC has `Combined: 2`
(`ch14-nic-tcp2.txt` before the change, and `probe-nic-virtio.txt`).

Cause: each udpbench run is a new UDP socket, so a new source port, so a new flow hash. The NIC spreads flows over
its two receive queues; rnet has one AF_XDP socket, on queue 0. A frame arriving on queue 1 finds slot 1 of the
XSKMAP empty, the program falls back to XDP_PASS, and the kernel, which does not own the alias, drops it
(IpInAddrErrors). 25 requests per 5 s run is one per 200 ms timeout: two runs, 50 frames. Fix for chapter 14:
`ethtool -L ens4 combined 1` on virtio too (`nic-setup.sh`); chapter 15 puts a socket on every queue. The same
spread on gve was measured directly: 64 flows x 100 datagrams gave 3,129 frames on queue 0 and 3,310 on queue 1
(`ch15-rss-before.txt`, `ch15-rss-after.txt`).

## 3. veth hands XDP a half-done UDP checksum

What happened: on the single-VM veth test (rnet on xv0, kernel peer in a namespace), ping worked and every UDP
datagram was dropped: `udp_bad 2`, `recho: echoed 0 datagrams`.

Evidence: `ch14-veth-txcsum.txt`: tcpdump -vv on the peer's side shows `[bad udp cksum 0x143e -> 0x0b97!]` on both
datagrams; ICMP (whose checksum the kernel always computes in software) is fine.

Cause: veth advertises TX checksum offload, so the peer's kernel leaves the UDP checksum CHECKSUM_PARTIAL (only the
pseudo-header sum in the field) for "the NIC" to finish; there is no NIC, and AF_XDP copies the bytes as they are.
A real NIC finishes the checksum on the wire, which is why the cloud runs never saw it. Fix: `ethtool -K xv1 tx
off` in the peer namespace (`veth.sh`; `TXCSUM=on` reproduces the bug). rnet was right to drop them.

## 4. The first pings vanish: gve resets the link on every XDP change

What happened: the first zero-copy run on tcp-n2 answered nothing: `3 packets transmitted, 0 received`, and the XDP
program counted `redirected to AF_XDP 0`, `passed, not ours 6` in 10 s (SSH alone sends more than that).

Evidence: `ch14-linkreset-client.txt`, `ch14-linkreset-server.txt`; `ch14-zc-rping-server.txt` ends with the
`gve ... ens4: Device link is up.` lines, one per attach, zero-copy bind and detach.

Cause: gve reconfigures its queues, and takes the link down, when an XDP program is attached and again when a
zero-copy socket binds (the probe saw the same). The client started 3 s after the server, inside that window. Fix:
the client waits until one ping is answered (`bench.sh` and the reruns: `ready after 1`, since the wait itself
covered the reset).

## 5. "XSK_ZEROCOPY: yes" and still EINVAL on virtio_net

What happened: `xdp-loader features ens4` on the e2 says `NETDEV_XDP_ACT_XSK_ZEROCOPY: yes` (`ch14-nic-tcp2.txt`),
and a zero-copy bind fails: `bind ens4 queue 0 zero-copy: Invalid argument (os error 22)` (`ch14-virtio-zc.txt`).

Cause: zero-copy needs the program in the driver (native XDP), because the driver itself must receive into the
UMEM; virtio_net on Google Cloud refuses native XDP (`XDP expects header/data in single page, any_header_sg
required`, probe-xdp-setup-micro.txt / probe REPORT section 4), so only generic XDP remains, and generic XDP is
copy mode by definition. The feature bit describes the driver, not this device's configuration. Because rnet binds
with `XDP_ZEROCOPY` explicitly, this is an error, not a silent fall back to copy mode.

## 6. Window 32 measures the network, not the server

What happened: at window 32 every variant, kernel or rnet, zero-copy or copy, landed between 101k and 129k req/s.

Evidence: `ch14-cpu-*-server.txt`, `ch14-cpu-*-client.txt`: during the zero-copy run the server's busy CPU was 17.6%
and the client's 58%; neither was saturated. 32 requests in flight over a ~250 us round trip allow 32 / 250 us =
128k req/s (Little's law), which is where they all are. The number that separates the servers is CPU time per
request: 2.00 us (rnet zero-copy), 2.21 us (rnet copy, gve), 4.01 us (kernel, n2); 3.85 us (rnet copy, virtio),
5.89 us (kernel, e2).

## 7. The fabric picks a latency per flow

What happened: run-to-run p50 at window 1 jumped between two values, about 230 us and about 272 us, for rnet and
for the kernel alike, and the whole level drifted by tens of microseconds between sessions minutes apart
(zero-copy p50 193-272 us in the first session, 252-296 us in the rerun).

Evidence: `ch14-ab-zc-kernel-w1.txt`: rnet zero-copy (10.128.0.46) and the kernel (10.128.0.45) on the same VM,
alternating 3-s runs, 12 rounds. Both show the two levels, switching between runs, never inside one. Medians of the
12 p50s: rnet 233.0 us, kernel 241.7 us; minimums 214.7 and 230.7 us.

Cause (inference, not proved): each run is a new source port, so a new flow, and the VPC's path for a flow depends on
its hash. The server's own share of a 230 us round trip is a few microseconds (section 6), smaller than the
difference between two paths.

## 8. Unexplained: a 15-second blackout in copy mode on virtio

What happened: in the second copy-mode benchmark on tcp2 (after the fix in story 1), window-32 run 2 lost 96
requests (3 timeouts of 32) and runs 3-5 got `sent 800 received 0`; recho kept running and exited normally.

Evidence: `ch14-stall-client.txt`, `ch14-stall-server.txt`: `redirected to AF_XDP 1217636` against `rx_frames
1217604`: the XDP program saw only 32 frames more than rnet received, so the 2,400 requests of runs 3-5 never
reached the XDP hook on tcp2 (no `k_` drop counter moved, `passed, not ours 28`). Not reproduced in two further
attempts (4 x 5 s at ~120k req/s, then the full benchmark, `ch14-bench-copy-tcp2.txt`).

Not explained. The requests left the client (`sent 800`) and did not reach the guest's XDP hook; whether the e2's
virtual NIC, its single receive queue, or the network dropped them, I could not tell from what was recorded. Worth
a tcpdump on the client and `ethtool -S` on the server if it comes back.

## Second session, 2026-11-30: TCP over AF_XDP

Lab: tcp-n2 recreated (n2-standard-2, gVNIC `queue-count=2`, `ethtool -L ens4 rx 1 tx 1`, alias 10.128.0.49),
client tcp3 (e2-standard-2, virtio_net; alias 10.128.0.50 for its own copy-mode runs), kernel 7.0.0-1018-gcp.

## 9. TCP would have believed the UMEM was endless (found by reading, fixed before it bit)

What happened: nothing visible. Before the first TCP run I read how TCP decides how many segments to make: since
chapter 11, `stack/tcp.rs` stops a burst when `Tx::room()` is 0, so a full device queue makes TCP wait instead of
dropping its own segments. `FrameQueue` (TAP) implements `room`; `XskTx` did not, and the trait's default is
`usize::MAX`. With UDP echo (one frame per request) that never mattered.

Cause: `XskTx::alloc` returns `None` when no UMEM send frame is free; with the default `room`, TCP would have
kept making segments that `alloc` refused (`tx_no_frame`), each one a retransmission later. Fix (dev/xsk.rs,
`impl Tx for XskTx`, 13 lines): `room` = free frames on our list + addresses waiting on the completion ring,
capped by free TX ring slots. Evidence that it was not yet needed: no `tx_no_frame` line in any server file of
this session (`ch14-http-n2-*-server.txt`), because 2048 send frames hold 2.9 MB of segments, more than the
windows of these runs. Not proved by a failing run; written down so chapter 16's larger files do not find it.

## 10. The client is the limit again, so the result is CPU per request

What happened: at 50 connections every server, rnet in any mode and the kernel, served 89,500 to 95,800
requests/s with the 13-byte page (`ch14-http-n2-summary.txt`), within 7% of each other.

Evidence: the client's two CPUs were 1.98 to 2.00 busy in every one of those runs (column "client CPUs"); the
server's were 0.73 to 0.86. wrk with two threads on an e2-standard-2, plus its kernel's TCP, is saturated; story 6
again, for TCP. What separates the servers is busy CPU time per request on the server VM: 7.86 us (zero-copy),
7.75 (copy), 9.43 (TAP behind the kernel's forwarding), 9.08 (nginx), 9.56 (rhttpd-k). A second client VM would
be needed to find the servers' own limits (chapter 16).

## 11. Round 1 was slower than rounds 2 and 3, for two modes only

What happened: zero-copy with the 16 KiB page gave 27,520 requests/s in round 1 and 39,610 and 39,942 in rounds
2 and 3; copy mode with the 13-byte page gave 65,152 in round 1 and 95,358 and 95,753 later.

Evidence: `ch14-http-n2-zc-1-client.txt`, `ch14-http-n2-copy-1-client.txt` against rounds 2 and 3. The CPU per
request barely moved (23.70 against 23.29-23.35 us; 8.03 against 7.68-7.75 us): the server did the same work
per request and was asked for fewer, and the client was not saturated in those runs (1.65 and 1.71 CPUs). The
other modes were steady across rounds. Not explained; the medians in the chapter include round 1, and the spread
is reported.

## 12. Unexplained: the TAP path stalls at 16 KiB pages

What happened: rhttpd on tap0 behind the kernel's IP forwarding, wrk with 50 connections asking for the 16 KiB
page: p99 of 843, 975 and 1,020 ms in the three rounds, and `timeout 6` in wrk's socket errors every round.
The 13-byte page on the same path was clean (p99 682-1,080 us).

Evidence: `ch14-http-n2-tap-{1,2,3}-server.txt`: rnet counted 11 to 12 retransmissions per run (6 fast, 3-4
rescue) and `tcp_tx_queue_full` 195,521 to 205,118 (its 256-frame TAP queue full, waiting for the flush, which is
by design). Rounds 2 and 3 also record where the kernel could have dropped: the second column of
`/proc/net/softnet_stat` (backlog drops) stayed 0 on both CPUs, `tc -s qdisc` on ens4 says `dropped 0`, and
tap0's own counters show no drops either way. rnet's minimum RTO is 1 s (as RFC 6298 says, against Linux's
200 ms), which matches a p99 just under 1 s if some losses were repaired only by the timer.

Not explained: a dozen retransmissions in 180,000 responses cannot by themselves put 1% of requests above 800 ms,
and no counter I recorded shows where the segments were lost. Next step if it matters: tcpdump on tap0 and on
ens4 at once, and the client's `nstat` for TcpRetransSegs and its virtio receive drops. The AF_XDP runs with the
same page had no retransmission at all.

## Final pass, 2026-11-30: chapter 14's table on the final rnet

Lab: tcp-n2f (n2-standard-2, Intel Cascade Lake, gVNIC `queue-count=2`, alias 10.128.15.194) and tcp-e2f
(e2-standard-2, alias 10.128.15.195 for its own copy-mode runs), both spot VMs, kernel 7.0.0-1018-gcp; rnet as
chapter 16 left it, with the cheaper scheduling of warstories-ch16.md story 6. Files `ch14-http-final-*`,
`ch14-final-http-n2-summary.txt`, `ch14-http-e2final-*`, `ch14-final-http-e2-summary.txt`.

## 12, continued: the TAP stall was the poll's order, found in chapter 16

The 16 KiB load on TAP now has a p99 of 3.54 to 3.71 ms and no wrk timeout in three rounds
(`ch14-http-final-tap-{1,2,3}-client.txt`), against 843 to 1,020 ms and 6 timeouts per round in the first
measurement. The cause is chapter 16's story 3: `tcp_poll` visited sockets in table order, the first ones filled the
256-frame TAP queue every turn, and the same few connections waited turn after turn; nothing was lost, which is why a
dozen retransmissions could not explain the tail. The fair poll (start where the queue filled) removed it. rnet still
retransmits on this path, more than before (265, 603 and 793 segments per run, 167 fast retransmits and 85 rescue
retransmits in round 2), and none of the server's counters (softnet backlog drops, tap0's drops, the qdisc on ens4)
shows where; the losses are now repaired by SACK recovery, not by the 1 s timer (one timeout in three runs).

A lab detail on the way: `bench-server.sh tap` failed with `tap0: Operation not permitted` on the fresh n2, because
`sudo -u "$SUDO_USER" sh tap-fwd.sh up` runs tap-up.sh with SUDO_USER set to root, so tap0 was created for user 0.
On the first n2 tap0 already existed. `bench-server.sh` now passes SUDO_USER through.

## 13. Two minutes of loss in round 2

What happened: in round 2, rnet in zero-copy retransmitted 144 segments (14 after a timeout) in its 16 KiB load, and
copy mode, which ran next, 448 (68 timeouts) over all three of its loads, one connection included
(`ch14-http-final-zc-2-server.txt`, `ch14-http-final-copy-2-server.txt`). Their p99s were 648 ms, 978 ms, 790 ms
and 891 ms; one connection in copy mode managed 810 requests/s. Rounds 1 and 3 of both modes, and a fourth round run
afterwards, retransmitted nothing, nor did the e2-server runs.

Evidence it was not rnet's own queue: every server file has `completions` equal to `tx_frames` and `redirected`
equal to `rx_frames`, no `tx_no_frame`, no `fill_deferred`. A single connection with 13-byte answers lost segments
too, which no queue in rnet fills.

Not explained: the losses were outside the server process, in a two-minute window, and nothing recorded says
where (the client's receive path or the network). The chapter reports medians over four rounds and says so.
