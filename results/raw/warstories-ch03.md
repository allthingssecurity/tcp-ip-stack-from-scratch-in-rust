# War stories, chapter 3

## "length 46": tcpdump and rnet disagreed about our own ARP reply

What happened: the first run of ch03-ethernet/run.sh printed rnet's trace line
`Out ... Reply 10.0.0.2 is-at 02:00:00:00:00:02, length 28` while tcpdump on tap0 printed the same frame as
`... length 60: Reply 10.0.0.2 is-at 02:00:00:00:00:02, length 46`. The kernel's own ARP frames showed
`length 42: ... length 28` in both.

Evidence: results/raw/ch03-run.txt (both traces), ch03-arp.pcap.

Cause: rnet pads every frame to the Ethernet minimum of 60 bytes (64 with the FCS), so 18 zero bytes follow the
28-byte ARP packet; tcpdump's "length" after an ARP decode is everything after the Ethernet header. The kernel
writes 42-byte frames to a TAP device: on a real NIC, padding is the driver's or the hardware's job, and the TAP
driver has no hardware. rnet's trace had the 28 hard-coded; it now prints the payload length the way tcpdump does.
The padding itself is correct and harmless here.

## The kernel comes back to check

What happened: in part 4 of the run, `ip neigh` showed the kernel's entry for 10.0.0.2 go REACHABLE -> STALE (at
44 s) -> DELAY (at 50 s, when the next ping used it) -> REACHABLE again at 56 s, and the capture shows a unicast
`Request who-has 10.0.0.2 tell 10.0.0.1` to 02:00:00:00:00:02 5.6 s after that ping. (An earlier run, whose
output was replaced by the final one, went STALE after 24 s: the reachable time is random between half and one and
a half times base_reachable_time_ms, neigh_rand_reach_time() in net/core/neighbour.c.)

Cause: Linux's neighbour state machine (net/core/neighbour.c): an echo reply does not confirm reachability, so
after delay_first_probe_time (5 s) in DELAY the kernel probes with up to ucast_solicit (3) unicast requests. rnet
must answer unicast requests, not only broadcasts, and must refresh its own entry from them (RFC 826 merge); it
does both.

## arping's requests name a target MAC; the kernel's don't

tcpdump shows `who-has 10.0.0.2 (ff:ff:ff:ff:ff:ff) tell 10.0.0.1` for arping's first request and
`(02:00:00:00:00:02)` for its second (unicast), while the kernel's own requests leave the target MAC zero and
tcpdump prints no parentheses. rnet ignores the field, as RFC 826 allows. Its trace prints it like tcpdump now.
