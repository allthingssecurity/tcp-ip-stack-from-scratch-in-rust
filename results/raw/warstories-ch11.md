# War stories, chapter 11 (congestion control)

## 1. Slow start at a quarter of the speed: the kernel's stretch ACKs

What happened: in the first two-loss runs on tap0 (run.sh part 2, before the fix), rnet's slow start grew by
about two segments per ACK and took far more round trips to reach a window of 30 than the 10, 20, 40 the simulator
showed.

Evidence: the capture of that run (an earlier `ch11-two-reno.pcap.txt`, since overwritten): rnet sends 10
segments, the kernel answers with three ACKs (`ack 547281882`, `ack 547293466`, `ack 547294914`), the second
covering eight segments at once; rnet then sent 14 segments, not 20.

Cause: generic receive offload, on by default on a new TAP device. The kernel merges a burst of rnet's segments
into one large packet before TCP sees it and acknowledges the merged packet. With GRO off on tap0 (as run.sh sets
it later, for netem's sake), the kernel's ACKs come one per segment again (`ch11-two-reno-1.pcap.txt` of the final
run). rnet's slow
start followed RFC 3465 with L = 2: at most two segments of growth per ACK, so an ACK of eight grew the window by
two. Linux's `tcp_slow_start()` adds every segment acknowledged, up to ssthresh. rnet now does the same
(`tcp/cc.rs`, `slow_start`), and its test `slow_start_doubles_the_window_every_round_trip` passes either way
because rnet's own receiver ACKs every second segment.

## 2. rnet dropped its own segments: a 256-frame transmit ring

What happened: at 0% netem loss and 20 ms of delay, rnet's CUBIC sent at 105 to 136 Mbit/s (run.sh part 3, first
run) with 18 to 240 retransmissions per run, while the kernel sent 1.2 Gbit/s through the same netem between two
namespaces. netem reported `dropped 0`.

Evidence: `diag.sh` (code/ch11-congestion) around one 8-second send: `tx_no_room 329` in rnet's own counters and
`tcp_retransmits 329`; softnet drops 0, tap0 counters unchanged, netem dropped 0.

Cause: the TAP device's transmit queue (`FrameQueue`, 256 frames) fills before the driver flushes it: the driver
takes up to 64 frames per wakeup, every ACK in the batch opens the window, and TCP produced more segments than the
queue holds. `send_ip` dropped the rest and counted `tx_no_room`; TCP had already recorded them as sent, so each
came back as a loss: a retransmission and a congestion window cut, for a segment no network ever saw. Fix: `Tx`
got a `room()` method (default unlimited; `FrameQueue` and `NetTx` report their free slots) and `tcp_flush` stops
making segments when the queue is full; what is left goes after the next flush. Linux has the same idea in TCP
Small Queues and in the qdisc's back-pressure: TCP never hands the device more than it can take.

## 3. ssthresh set from a flight that recovery had inflated

What happened: through a 20 Mbit/s bottleneck with 100 ms of delay, rnet's first version alternated between long
fast recoveries and timeouts; after each timeout ssthresh was 1.2 to 1.4 MB, four times what the path holds, and
slow start ran straight into the queue again.

Evidence: the `rnc --cwnd` output of that first 30-second run (an earlier version of run.sh part 1; the file
was overwritten by the final run): recovery entered with 873,144 bytes in flight, a timeout 1.64 s later with
2,473,184 bytes in flight, then `ssthresh 1236592`; 12 timeouts and 6,391 retransmissions in 30 s.

Cause: two things together. A retransmission was itself lost, which RFC 6675 cannot see (chapter 12), so SND.UNA
stayed put while SACKs let new data out for 1.6 s and the flight grew; then the timeout computed ssthresh from that
flight (RFC 5681 equation 4). Linux's `tcp_enter_loss()` keeps the ssthresh of a recovery the timeout interrupts
("Reduce ssthresh if it has not yet been made inside this window"); rnet now does the same (`again` in
`on_timeout`), and chapter 12 adds detection of lost retransmissions.

## 4. netem saw 64 KB packets on a device with GSO off

What happened: chapter 12's experiment with four losses in one window, the kernel sending to rnet (an nftables rule
in the output hook drops the kernel's data packets number 40, 42, 44 and 46), showed no retransmission at all in
the capture, and the rule's counter said `counter packets 1 bytes 24932 drop`: one packet of 24,932 bytes, 17
segments, although `ethtool -K tap0 gso off gro off` had run first.

Evidence: `results/raw/ch12-run.txt` part 3 (the first batch); tcpdump on tap0 shows only 1448-byte segments,
because it sees packets after the software segmentation, while the output hook and the root qdisc (netem) see them
before it.

Cause: Linux's TCP builds GSO packets whether the device offers GSO or not, and segments them in software only when
they are handed to the device, after the qdisc. So netem on tap0's egress drops a whole burst of up to 64 KB at a
time, and an nftables rule counts bursts, not segments. Turning GSO off on the device is not enough; limiting the
packets to one segment is: `ip link set dev tap0 gso_max_segs 1` (run.sh of chapters 11 and 12 now do it). All
kernel-to-rnet runs with netem were redone with it. Runs between two namespaces were not affected: there netem sits
on the receiver's ingress, after the veth pair has segmented the packets. Chapter 8's kernel-to-rnet runs (section
8.7) were made before this was known.
