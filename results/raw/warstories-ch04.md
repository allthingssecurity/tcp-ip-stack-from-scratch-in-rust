# War stories, chapter 4

## An ICMP error that came out as an ARP request

What happened: the loopback test `hostile_input_is_counted_not_trusted` fed B a TCP segment (Part II's protocol)
and expected an ICMP protocol unreachable in B's transmit queue. The queue held one frame, but it would not parse
as IPv4: `called Result::unwrap() on an Err value` at rnet/tests/loopback.rs.

Cause: B had never heard from A at the link layer (the test injected the IP packet directly), so B did what a
host must: it queued the ICMP error and sent an ARP request for 10.0.0.1. The frame in the queue was the ARP
request. The fix was in the test (A first sends B an ARP request, as the kernel does before its first ping). The
lesson stays: every packet rnet sends, error messages included, waits for ARP.

## The kernel's echo replies have no DF, ours do

Captures (ch03-run.txt, ch04-run.txt): the kernel's echo requests carry `flags [DF]`, its echo replies
`flags [none]`; rnet's carry DF on both. Linux's ICMP control sockets are created with
`inet_sk(sk)->pmtudisc = IP_PMTUDISC_DONT` (net/ipv4/icmp.c at v7.0, line 1772). rnet sets DF on every packet
that fits the MTU (Config::ipv4.dont_fragment). Both are allowed; the difference is visible only with -v.

## Google Cloud is silent between hop 1 and the destination, and the path moves

What happened: the TTL sweep from rnet through the kernel's NAT always got "Time to live exceeded" from 10.0.0.1 at
TTL 1 and nothing at all after it until 8.8.8.8 itself answered. Where the answers started moved during the
afternoon. Runs at 13:14, 13:23 and 13:32 UTC (outputs replaced by later runs; lines copied from them):

    rnet   -t 12  (silence)
    rnet   -t 13  64 bytes from 8.8.8.8: icmp_seq=1 ttl=114 time=2.041 ms
    kernel -t 11  (silence)
    kernel -t 12  64 bytes from 8.8.8.8: icmp_seq=1 ttl=115 time=0.536 ms

At 13:38 even TTL 14 (rnet) and 13 (kernel) were silent, and a probe from the VM a minute later
(`ping -t N 8.8.8.8` three times over 15 s) got replies from TTL 14 up, never below. The 13:41 run, the first with
the TTL 1 to 20 sweep, printed:

     2:-- 3:-- 4:-- 5:-- 6:-- 7:-- 8:-- 9:-- 10:-- 11:-- 12:-- 13:-- 14:--
    15:reply 16:reply 17:reply 18:reply 19:reply 20:reply
    (kernel) 1:-- ... 13:-- 14:reply 15:reply ...

and the final run at 13:46 (ch04-run.txt) was back to 13 for rnet and 12 for the kernel. The replies' own TTL changed at the same time (115 for the kernel's pings before,
118 after), so the route between the VM and 8.8.8.8 changed in both directions.

Cause: the kernel forwarding rnet's packets is hop 1 and does what a router does with a TTL of 1. Past it,
routers on the way to 8.8.8.8 decrement the TTL but no Time Exceeded from any of them reaches the VM (Google
Cloud's documentation says its virtual gateways neither decrement TTL nor answer ICMP). rnet always needs one more
TTL than the kernel's own ping, because the kernel is a hop.

## The kernel did not answer rnet's first ARP request (unexplained)

What happened: in the final run (ch04-run.txt, section 4) rping's three pings to 8.8.8.8 came back after 1002.375,
501.705 and 1.080 ms. tcpdump on tap0 (ch04-ip.pcap) shows why: rnet's ARP request for 10.0.0.1 at
1795959908.130252 got no reply; rnet's retry at 909.131551 got one 22 microseconds later, and all three queued
echo requests left together. The kernel's reply to the first request never reached tap0's capture point.

Reproduction: ch04-ipv4/arp-after-nat.sh (not part of run.sh) starts 20 fresh rping processes against
10.0.0.1, ten right after nat-up.sh and ten without. A first, unrecorded run: two of the ten without NAT took
1001.260 and 1001.351 ms. The recorded run (results/raw/ch04-arp-mystery.txt): one of the ten with NAT took
1001.297 ms, the rest 0.09 to 0.43 ms. So NAT is not the trigger. ch04-ipv4/carrier.sh measures, over 20 fresh
processes with gaps of 0.2 to 1.5 s, the time from start to carrier up (4 to 7 ms) and to the kernel's operstate
up (7 to 11 ms) and tap0's tx_dropped: no lost reply and no drop counted (same file; one round missed both
timestamps because rping finished before the first poll).

Not proven: my best guess is a race between a new process attaching to tap0 and Linux's deferred handling of the
previous process's carrier loss (linkwatch runs a non-urgent carrier-down event up to a second later and swaps in
the noop qdisc, which drops what the kernel sends), but the carrier test did not reproduce the loss, so this
stays a guess. What is shown: the kernel sometimes sends no reply to a fresh rnet's first request, and rnet's
once-a-second ARP retry (RFC 1122 2.3.2.1) turns that into a one-second delay instead of a failure.

## rping panicked when grep closed the pipe

What happened: the new sweep ran `rping ... | grep -q "bytes from"`. grep exits at the first match, and the next
`println!` in rping hit a closed pipe: `thread 'main' panicked at .../std/src/io/stdio.rs:1166:9: failed printing
to stdout: Broken pipe (os error 32)` (in the 13:38 run's output).

Cause: Rust's runtime sets SIGPIPE to "ignore" before main, so a write to a closed pipe returns EPIPE instead of
killing the process, and `println!` panics on any write error. C tools get the default action and die quietly.
Fix: `rnet::dev::default_sigpipe()` (one `signal(SIGPIPE, SIG_DFL)`, in the module that holds rnet's unsafe code),
called at the top of every app's main.

## netem corrupt: every flipped bit was caught, and the counters add up

100 pings with `netem corrupt 10%` on the kernel's side of tap0 (final run, ch04-run.txt): 91 replies. rnet's
counters: eth_not_for_us 2 (the bit landed in the destination MAC), ip_bad_header 2 (IP header checksum), icmp_bad
5 (ICMP checksum): 2 + 2 + 5 = 9 lost. tcpdump -vv flagged 7 frames, the same 2 + 5; the two with a damaged MAC
look like valid frames for some other machine. One damaged header read `10.0.0.1 > 42.0.0.2`, another
`10.0.128.1 > 10.0.0.2`: without the header checksum, rnet would have dropped the first as not for us and
answered the second to the wrong host. (An earlier run, 8 lost, had one flip that turned an echo request into
type 9, which tcpdump decoded as a "router advertisement" with a wrong checksum.) A one's complement sum catches
every single-bit error.
