# War stories, chapter 6

## 1. Linux scales its window after a simultaneous open with a peer that does not

**What happened.** In the simultaneous open of `run.sh` section 6, every segment the kernel sent after the
handshake advertised `win 63`; with 300,000 bytes to send (section 7), rnet sent 44 full segments and then
thousands of 78-byte ones, and the transfer took 1.09 s instead of the 4 ms of an ordinary open.

**Evidence.** `ch06-run.txt` sections 6 and 7; `ch06-simopen.pcap`, `ch06-simwin.pcap`, `ch06-normal.pcap`.
rnet's SYN and SYN-ACK carry only `options [mss 1460]`; the kernel's SYN and SYN-ACK carry `wscale 10`. The
kernel's windows afterwards are 63, 66, 69, 78: 64512, 67584, 70656 and 79872 bytes shifted right by 10.

**Cause (proved in the source).** RFC 7323 2.2: "both sides MUST send Window Scale options in their <SYN>
segments to enable window scaling in either direction." In `tcp_rcv_synsent_state_process()`
(net/ipv4/tcp_input.c, v7.0), the SYN-ACK branch resets `snd_wscale` and `rcv_wscale` to 0 when the peer did not
offer the option (`if (!tp->rx_opt.wscale_ok)`); the crossed-SYN branch ("We see SYN without ACK. It is attempt of
simultaneous connect with crossed SYNs.") has no such check, so `rcv_wscale` stays at the 10 chosen when the
kernel sent its own SYN, and every window it advertises is shifted by 10. rnet reads the window unscaled, as it
must. Between two Linux hosts the bug never shows: both always offer window scaling. A peer that does not scale
(lwIP by default, rnet until chapter 9) meets it on every simultaneous open, which is what TCP hole punching uses.
A web search on 2026-11-29 found no report of it (only a related 2024 netfilter conntrack fix for window
scale and simultaneous open, https://lists.openwall.net/netdev/2024/01/31/350); it has not been reported
upstream from this book.

**What it also showed about rnet.** rnet sent 78-byte segments as fast as the windows allowed: no sender-side
silly window avoidance (RFC 9293 3.8.6.2.1). Chapter 9 adds it.

## 2. A retransmitted SYN queued behind its own original

**What happened.** rnc connected to the kernel's port 9 and the capture showed two identical SYNs in the same
microsecond, then two RSTs (`ch06-dup-syn.txt`); another run caught the same on port 6004
(`ch06-dup-syn.pcap`, `ch06-run-dup-syn.txt` section 7).

**Cause.** rnet's first ARP request after attaching to tap0 went unanswered (the intermittent loss chapter 4
could not explain; `warstories-ch04.md`), so the SYN waited in the ARP queue for the retry one second later. The
retransmission timer had started when TCP produced the SYN, so it fired at the same second, and the copy joined
the original in the ARP queue; the ARP reply released both.

**Fix.** Linux does not retransmit a segment whose earlier copy is still in a host queue (`__tcp_retransmit_skb`
returns -EBUSY when `skb_still_in_host_queue()`, net/ipv4/tcp_output.c at v7.0). rnet now defers the
retransmission timer while the next hop's ARP resolution is pending (`ArpCache::is_pending`,
`TcpSocket::defer_rto`, called from `tcp_poll`); the test `no_second_copy_while_arp_is_pending` drops the first
ARP request in the simulator and finds one SYN. (In the recorded `ch06-run.txt` every first ARP request was
answered; an intermediate run with the fix, not kept, showed one SYN after a lost one.)

## 3. The simulator ran the application in the wrong place

The first version of `Sim::run_until` called the test's closure before each step, and a step received frames and
then polled the stacks. An echo therefore always left in a second segment after a pure ACK, while the real
driver (receive, application, poll) piggybacks it. The handshake test caught the difference against the live
capture; `run_until` now calls the closure between receiving and polling, like the driver.

## 4. tcpdump lost the end of a capture

`ch06-simwin.pcap` from one run ended 0.27 s before the transfer did: 447 segments (34,910 bytes) missing, though
tcpdump ran for another 0.5 s. With the default TPACKET_V3 ring, packets reach tcpdump in blocks; stopping it
with SIGINT dropped the block still being filled. `--immediate-mode -U` fixed that, and broke something else:
immediate mode gives each frame a slot of the full snapshot length (262,144 bytes), so the default 2 MiB buffer
held only a few frames, and a burst of 44 segments lost about 30 of them (`ch06-normal.pcap` of one run carried
256,465 of the 300,000 bytes the server received). Every capture in chapters 6 to 8 now uses
`--immediate-mode -U -B 32768`.

## 5. Data that arrived before accept was acknowledged and thrown away

**What happened.** In one recorded run (`ch06-run-early-data.txt`, section 1), nc's "hello" reached rnet in the
same batch of frames as the handshake's last ACK. rnet acknowledged the six bytes (`Flags [.], ack 3475642165`)
but recho never saw them: no "6 bytes on TCP" line, no echo, and nc printed nothing.

**Cause.** A connection that completes its handshake waits in the listener's accept queue, not yet owned by the
application. `text_and_fin` threw away the data of any socket "not owned", a rule meant for sockets the
application had closed, so a connection's first bytes vanished whenever they arrived before `tcp_accept`. On
tap0 that needs the ACK and the data in one batch, which is rare: thirty 1 MB echoes in a row with the old binary
all came back whole.

**Fix.** `TcpSocket::released` marks a socket the application closed; only those discard data. The test
`data_before_accept_is_kept` sends data before the server accepts. This is very likely also the cause of the
unexplained checksum mismatch in chapter 7's first run (`warstories-ch07.md`, 1): the first segment of the
megabyte, dropped after being acknowledged, would change the echo exactly that way.
