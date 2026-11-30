# War stories, chapter 8

## 1. A second of ARP in the RTT estimate

**What happened.** In the first run of `run.sh` (`ch08-arp-rtt.txt`), the tail-loss experiment with
`--tcp rto_min=200ms` waited 2.296 s before retransmitting on a 10 ms path, and rnc reported `rtt:314.516/494.513`;
the backoff experiment waited 3.4, 6.9 and 13.7 s instead of 1, 2 and 4 (`rtt:603.108/707.221`).

**Cause.** Each rnc was a freshly attached process, and its first ARP request went unanswered (chapter 4's
intermittent loss). The SYN waited a second in the ARP queue; the RTO deferral of chapter 6 kept it from being
sent twice, but the SYN's transmission record still carried the time TCP had produced it, so the SYN-ACK gave a
first RTT sample of about one second: SRTT 1 s, RTTVAR 0.5 s. Ten 10 ms samples later SRTT had decayed only to
314 ms, and the RTO stayed above 2 s.

**Fix.** A segment whose timer fires while its next hop is still being resolved has an unknown time on the wire,
so `TcpSocket::defer_rto` marks every outstanding record as retransmitted, and Karn's rule takes no sample from
them. The test `no_second_copy_while_arp_is_pending` now also checks `srtt == None` and `rto == 1 s` after such a
handshake. The recorded `ch08-run.txt` shows 200 ms and 1, 2, 4 s.

## 2. Linux without SACK, against rnet

Not a bug, a measurement worth having (first run, 2026-11-29, section 5; story 4 has the corrected numbers): the kernel sending 2 MB to rnet through 5% loss
needed 4.428 s, 76 retransmissions, 28 Reno recoveries and 6 timeouts, because rnet's SYN offers no SACK. Between
two kernels with SACK the same loss gave no timeout at all (`ref-b-loss5.txt`, and `kloss.sh`'s five runs: 0 or 1
timeout each). With SACK switched off on both kernels (`kloss.sh LOSS 0`), 5 to 13 timeouts per run. Linux's tail
loss probe never runs against rnet: `tcp_schedule_loss_probe()` returns early unless the connection has SACK
(`research/notes-ch08.md`); the blackout capture shows the first retransmission at the RTO (0.217 s) and no
TCPLossProbes.

## 3. Two lines that looked like duplicates

Twice a line of `run.sh`'s output appeared twice (a data segment, later the kernel's SYN-ACK) and looked like a
retransmission or a kernel bug. Both times it was `sed`: the line matched two of the expressions in
`sed -n '1,3p;/.../p'` and was printed once for each. The captures (`ch08-fast.pcap`) hold it once. `run.sh` now
restricts the pattern expressions to lines after 3 (the run of 2026-11-30 shows the SYN-ACK once).

## 4. Section 5 was measured through netem that dropped whole bursts

**What happened.** Chapter 11 found that netem on tap0's egress sees the kernel's TCP packets before software
segmentation: GSO packets of up to 64 KB, so one netem drop loses a burst of segments (warstories-ch11.md, story
4). Chapter 8's section 5 (the kernel sending to rnet through `lossy.sh out ... loss`) was measured that way on
2026-11-29: netem reported `dropped 2` at 1% and `dropped 43` at 5%, against 23 and 76 retransmitted segments.

**Fix.** `run.sh` sets `ip link set dev tap0 gso_max_segs 1` after tap-up, and the whole script was rerun on tcp4
against the current rnet (2026-11-30, `ch08-run.txt`, the captures `ch08-*.pcap` replaced). netem now drops one
segment at a time: 14 at 1% (14 retransmissions) and 66 at 5% (73).

**What changed in the chapter.**
- 8.7, the kernel to rnet at 5%: 4.428 s, 76 retransmissions, 28 Reno recoveries, 6 timeouts became 5.450 s, 73,
  44 and 8; the conclusion (Reno recovery and timeouts without SACK, no tail loss probe) holds. A side note now
  explains `gso_max_segs 1`.
- 8.8: part 4's rnet runs (rnet's segments are single frames, so netem was never wrong there) and `kloss.sh`
  (netem on the receiver's ingress, after the veth pair) were not affected by the bug, but were rerun with the
  rest; the new numbers differ by run-to-run spread and by what rnet changed since (chapters 9 to 12, notably
  chapter 11's `Tx::room`). rnet at 5%: median 8.726 s (was 10.959), spread 3.9 to 9.8 s (was 3.3 to 26.2);
  Linux with SACK median 3.205 (was 3.699), without 5.734 (was 5.427). The ratios became 2.7 and 1.5 (were 3 and
  2). At 1% the old text said rnet was "as fast as Linux or faster"; the new runs overlap (rnet 0.37 to 1.42 s,
  Linux 0.15 to 1.14 with SACK, 0.11 to 0.72 without), so the text now says the columns overlap.
- 8.5 (one loss): 19 duplicate ACKs (was 18): the kernel ACKed each of the ten segments before the hole on its own
  (quick-ACK mode), and each of the 19 segments after it; the loss cost 10.3 ms (was 10.2).
- 8.6 and 8.9: same behaviour (1.001 s and 200 ms tail timeouts; 1, 2, 4 s backoff; blackout intervals 0.40,
  0.80, 1.60, 3.20 for rnet and 0.42, 0.89, 1.73 for Linux); listings and small numbers updated (rnet's fourth
  burst 22 ms before the end, was 17; the kernel's fourth retransmission 119 ms after it, was 125), and figure 8.3.
