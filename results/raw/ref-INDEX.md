# Kernel reference captures for Part II

Linux's own TCP on both ends, recorded on `tcp2` (e2-standard-2, kernel 7.0.0-1018-gcp, Ubuntu 24.04.5) on
2026-11-29, for chapters 6 to 12 to compare rnet against. Every `.txt` was made by
`code/lab/record.sh tcp2 results/raw/ref-X.txt 'flock -o $HOME/.vm.lock sudo sh ~/code/ref-kernel/X.sh [ARG]'`
(first line: VM, machine type, kernel, date). Each `.txt` holds the commands it ran (lines starting `$ `), the
programs' own output, `ss -tino`, `nstat` deltas and the capture as `tcpdump -n -tt` text; the `.pcap` files next to
them are the captures themselves (copied from /tmp/ref on the VM).

## Setup shared by every script (code/ref-kernel/netns.sh)

- Namespace `a` = 10.0.3.1 on `va` (client, bulk sender); namespace `b` = 10.0.3.2 on `vb` (server, receiver);
  one veth pair, MTU 1500, so MSS 1460 (1448 bytes of payload with timestamps). IPv6 off.
- `ethtool -K tx off tso off gso off gro off` on both veth ends: one segment in a capture is one wire-size segment,
  with a real checksum (rnet sends that way). A fresh veth has tx-checksumming, TSO and GSO on (ref-sysctl.txt).
- `net.ipv4.tcp_no_metrics_save=1` in both namespaces (no cached ssthresh/RTT between runs). Everything else is the
  namespace default, listed in full in ref-sysctl.txt (cubic, SACK, timestamps, window scaling, RACK on).
- Loss and delay: netem on b's ingress through an ifb device (`netem_in`), the placement tc-netem(8) recommends.
  So captures on `va` (`*-sent.pcap`, or plain names) are the sender's view: every transmission, ACKs arriving one
  RTT later. `*-recv.pcap` (on `ifb0`) is what survived netem, with the time b's stack received it.
- Clients and servers: `code/ref-kernel/reftool.py` (Python 3 standard library). Each process prints times from
  its own start, so the client's and server's `[ s.mmm]` stamps are not on one clock; the tcpdump `-tt` stamps are.
- ss on Ubuntu 24.04 prints timers like `1.401ms` meaning 1.401 s (see research/notes-ch01.md); `017ms` is 17 ms.

## Files

| File | What it shows | Made by |
|---|---|---|
| ref-sysctl.txt | `sysctl net.ipv4.tcp_*` in full in a fresh netns, the diff to the root netns, net.core buffers and qdisc, a fresh veth's offloads, RAM | `sysctl.sh` |
| ref-a-handshake.txt, .pcap | Handshake with the kernel's default options both ways (`mss 1460,sackOK,TS val .. ecr 0,nop,wscale 10`; SYN win 64240, SYN-ACK win 65160), 5 bytes each way, FIN/FIN-ACK/ACK; `ss -tino` on both ends after connect and after the exchange (rto:201, mss:1448, cwnd:10, rcv_space:14480); the SYN and SYN-ACK in `-v` form | `a-handshake.sh` (`reftool.py connect 10.0.3.2 5001 hold 1 --ss=a,b` against `serve 5001 echo`) |
| ref-a-closed.txt, .pcap | SYN to a closed port: `[R.], seq 0, ack ISN+1, win 0`, 22 us later; ECONNREFUSED at once; TcpOutRsts 1 on b | `a-closed.sh` |
| ref-a-synretry.txt, .pcap | SYN nobody answers (tc flower drop on vb ingress): 11 SYNs (1 + 10 retransmissions) at +0, 1.05, 2.07, 3.10, 4.12, 5.15, 7.19, 11.23, 19.55, 35.93, 68.19 s; connect() fails with ETIMEDOUT after 133.7 s; tcp_syn_retries 6, tcp_syn_linear_timeouts 4 | `a-synretry.sh` |
| ref-b-loss1.txt, b-loss1-sent.pcap, b-loss1-recv.pcap | 2 MB a -> b, netem `delay 10ms loss 1% limit 10000`: `ss` right after the handshake (first RTO `rto:211` with `rtt:10.153/5.076`), `ss` every 100 ms during the transfer (rto, rtt, cwnd, ssthresh, retrans, lost, sacked), netem's drop count, nstat on both ends (TCPSackRecovery, TCPFastRetrans, TCPLostRetransmit), the list of segments netem dropped (sent on va, never on ifb0), tshark's retransmission list (`tcp.analysis.rto` = time since the original), full capture as text | `b-loss.sh 1` |
| ref-b-loss5.txt, b-loss5-sent.pcap, b-loss5-recv.pcap | The same with 5% loss: 67 of 1449 data segments dropped, all recovered by SACK/RACK fast retransmit, no RTO (TCPTimeouts absent) | `b-loss.sh 5` |
| ref-b-rto.txt, .pcap | Retransmission timeouts: 3 MB through netem `delay 10ms rate 20mbit`, then 3 s in which b's ingress drops all TCP. Last ACK at .925, tail loss probe (new data) at 278.007, RTO retransmissions of the same segment at 278.247, 278.727, 279.687, 281.607 (gaps 0.48, 0.96, 1.92 s); `ss` every 100 ms shows `rto:239` before, then `rto:478 backoff:1`, `956 backoff:2`, `1912 backoff:3`, `cwnd:1`; TCPTimeouts 4, TCPLossProbes 1 | `b-rto.sh` |
| ref-c-nagle.txt, c-nagle.pcap, c-nodelay.pcap | write(50), write(50), read(100), 20 times on one connection. Nagle on: request 1 takes 0.217 ms, requests 2 to 20 take 40.8 to 41.1 ms (the second 50 bytes wait for the receiver's delayed ACK, 41 ms later in the capture). TCP_NODELAY: 0.068 to 0.179 ms, median 0.086 ms. Server: `reply 100` with TCP_NODELAY | `c-nagle.sh` |
| ref-d-zerowin.txt, .pcap | Receiver stops reading for 15 s, sender pushes 1 MB: window reaches 0 after 117,880 bytes (Recv-Q 117880), zero-window probes (pure ACKs, seq = SND.UNA - 1) at gaps 0.216, 0.432, 0.880, 1.728, 3.456, 6.912 s; the probe at +0.432 gets no answer (see below); window update `win 33` when the reader wakes; `ss -tinom` at 2, 6 and 12 s (`timer:(persist,...)`, skmem) | `d-zerowin.sh` |
| ref-e-close.txt, e-fin.pcap, e-halfclose.pcap, e-unread.pcap, e-linger0.pcap | e1 client closes first: FIN, FIN-ACK, ACK; `ss state time-wait` once a second: `timewait,58sec` at +1 s down to `017ms` at +60 s, then `timewait,,0` until the socket goes between +63 and +64 s. e2 half-close: client FIN after 1000 bytes, server's ACK of the FIN 40 ms later (delayed), server sends 2000 bytes 1 s later, then its FIN; ss shows FIN-WAIT-2 / CLOSE-WAIT. e3 server close() with 1000 unread bytes: `[R.]` instead of FIN, client read gets ECONNRESET (TCPAbortOnData). e4 SO_LINGER {1,0}: client sends `[R.]` | `e-close.sh` |
| ref-f-cc.txt | iperf3 -C cubic / reno / bbr, 15 s each, 3 runs, a -> b through netem `delay 20ms loss 1%` and `delay 20ms` (no loss): Mbit/s, retransmits, sender CPU; summary table (mean, min, max) | `f-cc.sh` |
| ref-g-sack.txt, g-sack1.pcap, g-sack0.pcap | Four segments lost in one window (nft in b drops data segments 40, 42, 44, 46; 10 ms delay): with SACK, one fast retransmit and three more retransmissions within 1 ms (one RTT of recovery), 300 kB done in 0.083 s; with `tcp_sack=0` on both ends, NewReno-style recovery retransmits one hole per RTT (gaps 10.3 ms), 0.104 s, TCPRenoRecovery 1 | `g-sack.sh` |

## Linux behaviour that differs from facts.md or the RFCs (measured above)

- SYN retries: facts.md's "TCP_SYN_RETRIES 6" and "1 s x5 then backoff" read as 7 SYNs; the kernel sent 11
  (10 retransmissions) with `tcp_syn_retries = 6`, because for a SYN the setting is a time budget ("67seconds" to
  the last retransmission, "131seconds" to the final timeout in ip-sysctl.rst, facts.md 2.2), and the linear
  timeouts fit more retransmissions into it. Gaps: 1.050, then 1.024 four times, then 2.048, 4.032, 8.320,
  16.384, 32.256 s; last SYN at +68.2 s, ETIMEDOUT at +133.7 s. RFC 9293 3.8.3 (MUST-23) asks for at least 3
  minutes for a SYN; Linux gives up after about 2 minutes 14 s.
- First RTO after the handshake on a 10 ms path: `rto:211` (rtt 10.153/5.076), not RFC 6298's 1 s minimum (2.4):
  Linux's floor is 200 ms plus the RTT; on a 0.04 ms veth path `rto:201`. The SYN's own RTO was 1 s (TCP_TIMEOUT_INIT).
- RTO backoff starts after a tail loss probe: TLP fired about 81 ms after the last transmission (about 2 x SRTT),
  then the first RTO 240 ms after the probe, then doubling (478, 956, 1912 ms in ss).
- With 1% and 5% random loss, Linux never needed an RTO: SACK + RACK recovered every loss by fast retransmit,
  including a lost retransmission (TCPLostRetransmit 1 at 1%). tshark marks most of these as plain
  "Retransmission", not "Fast retransmission", because RACK retransmits before three duplicate ACKs.
- Zero-window probes are pure ACKs with an old sequence number, not RFC 9293 3.8.6.1's one byte of new data; their
  interval starts at about the RTO (216 ms) and doubles. The receiver does not answer every probe: the one 432 ms
  after the previous answer got no reply, consistent with the per-socket limit on replies to out-of-window segments
  (`tcp_invalid_ratelimit = 500` ms).
- TIME-WAIT lasts 60 s (TCP_TIMEWAIT_LEN), not RFC 9293's 2 x MSL = 240 s; `ss` keeps showing the socket with an
  empty timer for about 3 more seconds before it disappears.
- close() with unread data sends RST instead of FIN (RFC 2525 2.17 behaviour); the peer's read gets ECONNRESET.
- Window scale on this VM is 10, not the 7 seen on the e2-micro in the probe: Linux picks the shift from
  `tcp_rmem[2]`, which depends on RAM (33554432 here, 8 GB VM).
- Delayed ACK: 40 to 41 ms (TCP_DELACK_MIN with HZ = 1000), and the first request of a connection is ACKed at
  once (quick-ack mode), so the Nagle stall starts with the second request.
