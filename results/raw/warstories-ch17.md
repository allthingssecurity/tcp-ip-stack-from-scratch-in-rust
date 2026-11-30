# War stories, chapter 17 (fuzzing)

Bugs the fuzzers found in rnet, and bugs in the fuzzing harness itself (the oracle is code too). Inputs are in
`results/raw/ch17-crashes/` (shrunk with `rfuzz min`; `rfuzz run TARGET FILE` replays one and, for the stack
target, prints every frame in and out; `ch17-crashes.txt` is that replay for each). The campaign numbers (which route found what, and when) are in `ch17-campaign.txt`.

## 1. An echo reply whose checksum was 0x0000 (icmp.rs, fixed)

**Input.** On the stack target, after the minimizer (`rfuzz min`): 621 bytes, 9 records
(`ch17-crashes/stack-d307698cc82bc4b3.min`, replayed in `ch17-crashes.txt`); the one that matters is an echo
request from 97.99.89.179 with identifier 0, sequence 0 and 59 zero bytes of data:

    #8 ctl 0x00 t=62.011000 In  IP (...) 97.99.89.179 > 10.0.0.2: ICMP echo request, id 0, seq 0, length 67
            Out IP (...) 10.0.0.2 > 97.99.89.179: ICMP bad (Checksum), length 67
    PANIC targets/src/check.rs:151: our ICMP: Checksum

On the icmp target the whole input is 8 bytes, `08 00 f7 ff 00 00 00 00` (`ch17-crashes/icmp-b5d5d91d9687a6af.min`):
the shortest echo request there is.

**Cause.** `icmp::request_to_reply` turns the type from 8 to 0 and patches the checksum with RFC 1624's Eqn. 3
(`checksum::update`). The request's checksum is 0xf7ff (the only non-zero word is 0x0800). The reply's words are
all zero, so their sum is +0 and the right checksum is ~(+0) = 0xffff. Eqn. 3 gives ~(0x0800 + 0xf7ff + 0x0000) =
~0xffff = 0x0000. A receiver that checks the RFC 1071 way (sum everything, expect -0) gets 0x0000 + 0 = +0 and
drops the reply: rnet's own `Message::parse` does, and so does Linux. `icmp-zero.sh` writes that reply into tap0
from 10.0.0.9 (`ch17-icmp-zero.txt`): `checksum 0x0000: IcmpInCsumErrors 0 -> 1`, `checksum 0xffff:
IcmpInCsumErrors 1 -> 1`. RFC 1624 section 3 rules the case out only
for IP headers: "Since there is guaranteed to be at least one non-zero field in the IP header, the checksum field
can never contain ~(+0), which is -0 (0xFFFF)." An echo reply has no such guarantee. Chapter 4's prose says 0xffff
is "a value a full recomputation never produces"; for this one message it is the value a full recomputation
produces. (Lead: that sentence in ch04-ipv4.md may want "for an IP header".)

**Found by** (`ch17-campaign.txt`). On the stack target, libFuzzer only: all three runs, the earliest at 10.1 s.
On the icmp parser target (whose invariant replies to every echo request it parses, `targets/src/parsers.rs:69`),
libFuzzer and rfuzz in every run, at 6.0 s and 6.7 s. The generator never: it never writes all-zero data.

**Fix.** `icmp.rs`, `request_to_reply`: when Eqn. 3 gives 0 and every other word is zero, write 0xffff. Unit test
`icmp::tests::all_zero_reply_gets_0xffff`. Chapter 4's listing of `request_to_reply` updated to match.

## 2. A broadcast MAC believed from ARP (arp.rs, fixed)

**Input.** Any ARP packet whose sender hardware address is a group address, from a host rnet already knows or for
rnet itself. Shrunk (`ch17-crashes/stack-d315008cc8374fa4.min`, 251 bytes, 4 records): rnet's SYN to 10.0.0.1 is
being retransmitted; record #3 is a mutated "Request who-has 0.0.0.0 tell 10.0.0.1" whose sender MAC is
01:00:5e:00:00:01. rnet already has 10.0.0.1 in its cache, so it "merges" the new MAC (RFC 826), and the next SYN
retransmission goes out as:

    finish  Out IP (...) 10.0.0.2.61354 > 10.0.0.1.5000: Flags [S], ...
    PANIC in finish targets/src/check.rs:110: RFC 1122 3.3.6: unicast IP 10.0.0.1 in a link broadcast to
    01:00:5e:00:00:01

**Cause.** `arp_input` updates the cache with `p.sender_mac` whatever it is, and `send_ip` then frames unicast IP
packets for that host with a group destination. RFC 1122 3.3.6: "When a host sends a datagram to a link-layer
broadcast address, the IP destination address MUST be a legal IP broadcast or IP multicast address." Every station
on the link receives the packet. Linux's `arp_process` has no check on the sender MAC either (v7.0
net/ipv4/arp.c; `notes-ch17.md`), and `arp-group.sh` shows the kernel doing exactly what rnet did
(`ch17-arp-group.txt`, `ch17-arp-group.pcap`): after "who-has 10.0.0.1 tell 10.0.0.9" with sender MAC
ff:ff:ff:ff:ff:ff, `ip neigh` shows `10.0.0.9 lladdr ff:ff:ff:ff:ff:ff STALE` and the kernel's ping goes out as
`02:00:00:00:00:01 > ff:ff:ff:ff:ff:ff ... 10.0.0.1 > 10.0.0.9: ICMP echo request`; with 01:00:5e:00:00:01 the
same, to that multicast MAC. So rnet matched Linux and both break 3.3.6's MUST. smoltcp drops such packets: "Discard packets with non-unicast source addresses" in
`process_arp` (src/iface/interface/ipv4.rs).

**Found by.** All three routes, at 0.0 s in every run (the generator gives a broadcast or multicast sender MAC
to 5% of its ARP frames; the seed inputs contain ARP, and one mutated byte sets the group bit).

**Fix.** `arp.rs`, `ArpCache::insert`: a group MAC is never learned; packets waiting for that address stay queued
for a real answer. Unit test `arp::tests::group_addresses_are_not_learned`.

## 3. Time Exceeded about a datagram sent to a broadcast address (stack.rs, FIXED: lead applied the patch 2026-11-30)

**Input.** One frame (`ch17-crashes/stack-d30e708cc831ef46.min`, 149 bytes): the first fragment (MF set) of a UDP
datagram from 10.0.0.255 to 255.255.255.255, and nothing more. 30 s later:

    #0 ctl 0x00 t=0.000000 In  IP (... flags [+], proto UDP (17), length 132) 10.0.0.255.65535 >
       255.255.255.255.65535: UDP, length 65527
    finish  Out IP (... proto ICMP (1), length 56) 10.0.0.2 > 10.0.0.255: ICMP ip reassembly time exceeded
    PANIC in finish targets/src/check.rs:174: ICMP 11/1 about a packet to 255.255.255.255

Two things are wrong in that line: the error is about a datagram sent to a broadcast address, and it goes to a
broadcast address, because rnet took 10.0.0.255 for a host. `ipv4::is_unicast_host` only knows 255.255.255.255;
the subnet broadcast takes the routing table (`is_subnet_broadcast`), and `ip_input` does not ask it. RFC 1122
3.2.1.3: a host MUST silently discard a datagram whose source address is not valid, and the subnet's broadcast
address is not. The harness's invariant allowed rnet to send to a broadcast address, so only the first problem
was flagged; the second was found reading the replay.

**Cause.** The receive path does not answer broadcasts (`deliver` gets `broadcast` and checks it), but the
reassembler keeps only the first fragment's header and 8 bytes, and `poll` sends "fragment reassembly time
exceeded" from that quote through `send_icmp_error`, which checks the source and the fragment offset and not the
destination. RFC 1122 3.2.2: an ICMP error MUST NOT be sent about "a datagram destined to an IP broadcast or IP
multicast address". Linux re-routes the head fragment in `ip_expire` and `__icmp_send` refuses `RTCF_BROADCAST |
RTCF_MULTICAST` routes (`notes-ch17.md`).

**Found by.** All three routes in every run: the generator at 0.0 s, libFuzzer at 3.7 s, rfuzz at 4.2 s
(earliest of three).

**Fix (proposed).** `code/ch17-defence/lead/time-exceeded-broadcast.patch`, two hunks: in `send_icmp_error`,
return when `h.dst != self.cfg.ip`; in `ip_input`, drop a source that `is_subnet_broadcast`. Chapter 17 leaves
stack.rs alone, so it is not applied; `verify-patch.sh` applies it to a scratch copy, replays the campaign's
inputs and runs the generator and check.sh there (`ch17-verify-patch.txt`).

## 4. TCP crashes from one SACK check (FIXED in the defence half, see 6)

Inputs: `results/raw/ch17-crashes/stack-*.min` (shrunk), replayed frame by frame in `ch17-crashes.txt`; found by
the generator only, at 0.3 to 1.1 s (`ch17-campaign.txt`); still present in today's code (`ch17-verify.txt`, where
tcb.rs:1471 has moved to tcb.rs:1544).

**One cause, three panics.** `SackScoreboard::update` (tcp/sack.rs) accepts a block when `l.lt(r) && una.le(l)
&& r.le(nxt)`. Each comparison is modular and each can hold while the block is not inside `una..nxt`: a block
longer than half the sequence space "wraps" the window. In `stack-0514c057ca087bad.min`, a listener's new
connection has sent nothing yet (SND.UNA = SND.NXT = 1000001) and the peer's FIN carries
`sack 4 {1924752514:4022763070}{1523028039:3340979258}...`; for the first block l - una = 1,923,752,513 and nxt - r
= 1,272,205,227 are both "positive", and r - l = 2,098,010,556 < 2^31, so it is accepted. Then:

- `tcp/sack.rs:88` `self.sacked = self.ranges.iter().map(|&(a, b)| b - a).sum()`: two such blocks overflow u32
  (`attempt to add with overflow`, `stack-0514c057ca087bad.min`);
- `tcp/tcb.rs:1471` `rtx_pending`: `(to - from) - self.scoreboard.sacked_in(from, to)` underflows when the
  scoreboard claims more SACKed bytes in the range than it holds (`stack-8575a4cab375fa5b.min`: the ACK at #27
  carries 3 such blocks);
- `tcp/send.rs:79` `copy_out`: `self.data.range(off..off + n)` with `off` past the end of the buffer; `n` is
  clamped to 0, `off` is not (`stack-cbf9eee67c5a62a1.min`: everything is acknowledged, the FIN is out, and an ACK
  with 4 such blocks makes the retransmission path ask for the byte after the FIN). A slice bound is checked in
  release builds too: this one is a remote crash of a release rnet with one ACK, not only a debug-build overflow.

**Suggested fix (for the TCP code).** Check a block by offsets from SND.UNA, which do compose: with `w = nxt -
una`, accept only `l - una < r - una && r - una <= w` (all as u32). Clamp `off` in `copy_out` as well
(`let off = off.min(self.data.len())`). Linux validates SACK blocks in `tcp_is_sackblock_valid()`
(net/ipv4/tcp_input.c; not read for this note).

## 4b. The TCP option writer has no length guard (FIXED, see 6; not a live bug)

`tcp-b5edd21d969c2cab.min` (60 bytes, the tcp target): a 40-byte options area holding timestamps (10 bytes), MSS
(4) and 3 SACK blocks (26), with no padding. Written back by `segment::write` in Linux's NOP-padded layout
(`Options::wire_len`) the same options take 12 + 4 + 28 = 44 bytes, and the 4-bit data offset cannot describe a
64-byte header, so `write` produces a corrupt segment. rnet never builds this combination: it sends MSS only on a
SYN, and SACK blocks never on a SYN; timestamps with 3 blocks take 12 + 4 + 24 = 40 bytes and fit (that is why Linux
sends at most 3 blocks with timestamps). So it is a missing guard, not a bug rnet can trigger: a `debug_assert!(hl
<= 60)` in `write`, or a cap on SACK blocks in `wire_len`, would catch a later caller. Found by all three routes
within 4.1 s (the harness's round-trip assert, `targets/src/parsers.rs:98`).

## 5. The harness's own bugs

**Every input crashed.** The first stack pilot reported the RFC 1122 3.3.6 bug for 1,369,809 of 1,369,838 inputs.
The transmit queue is one `FrameQueue` reused across inputs (allocating 512 buffers per input costs more than most
inputs); the check ran on `q.front()` and popped only after it passed, so the failing frame stayed queued and
failed the next input, and the next. Fix: pop first, check after, and clear the queue when a run starts.

**Answers to a broadcast that were not answers.** The first rule was "while handling a broadcast frame, send no
ICMP error and no RST". It fired on RSTs and echo replies sent while rnet handled a broadcast ARP request: those
were packets queued earlier behind ARP for the very host that was now asking, released by its request. The rule
now applies to IPv4 input only.

**A round trip that compared padding.** The TCP target writes parsed options back and parses them again. A segment
with two SACK options (3 blocks, then 1) failed: `parse_options` lets the last SACK option win, as Linux does,
and the first option's blocks 2 and 3 stay in the array past `sack_len`. The derived `PartialEq` compared them. The
harness now compares `sack_blocks()`; not an rnet bug.

**Coverage that was the generator's.** Route (c)'s first campaign counted 323 edges on the Ethernet parser,
against 19 for the other two: the generator lived in the instrumented crate, and its own branches, and its calls to
rnet's writers and parsers, counted as coverage. It moved to the uninstrumented rfuzz crate, and the counters are
saved and restored around every call into the generator. The campaign was restarted.

**A silent panic.** The panic hook records panics quietly (a crash per input would flood the output), so a bug in
the generator itself (an empty datagram made a fragment list of length 0) ended rfuzz with exit code 101 and no
message. Panics outside `catch` are printed now.

## 6. The TCP fixes, and the proof (defence half)

**Cause, fixed.** `tcp/sack.rs` now checks a block by offsets from SND.UNA (`inside()`: `l - una < r - una <= nxt -
una`). Linux's `tcp_is_sackblock_valid()` (v7.0 net/ipv4/tcp_input.c) makes the same three modular tests rnet made
and a fourth, "Nasty start_seq wrap-around check": `if (!before(start_seq, tp->snd_nxt)) return false;`, which is
the one rnet lacked; its comment says "Current code wouldn't be vulnerable but it's better still to discard such
crazy SACK blocks". `tcp/send.rs` `copy_out` got a `debug_assert!` (on in the fuzz build) and a clamp, so a future
caller's bug cannot panic a release build. `tcp/segment.rs`: `Options::sack_fit()` leaves out SACK blocks that do
not fit in 40 bytes beside the other options, as Linux's `tcp_established_options()` does; the harness's round
trip compares against the fitted blocks.

**Proof** (`ch17-verify-tcp.txt`, built before the SYN cookie code went in): every shrunk input and every crashing
input the campaign saved replays with "no panic"; the copy_out assert did not fire on `stack-cbf9eee67c5a62a1.min`,
so the SACK check alone removed that crash. 300 s each on the stack target: generator 583,739 inputs, rfuzz 717,056,
libFuzzer 1,302,929, zero bugs; the tcp parser 60 s, zero; soak 2 million frames normal and hostile, zero, peak heap
1,259,666 and 993,390 bytes. Unit tests `sack::tests::blocks_that_wrap_the_window_are_ignored`,
`random_blocks_keep_the_scoreboard_inside_the_window`, `segment::tests::options_that_do_not_fit_lose_sack_blocks`.

**The soak's 4.9 MB is gone.** Section 7 of notes-ch17.md guessed that the jump from 0.88 to 4.93 MB of live heap
came with the first panic in the standard library (send.rs:79, a slice bound), whose backtrace std keeps parsed
debug information for. With the TCP panics gone the normal soak peaks at 1.26 MB. Consistent with the guess; still
not measured on its own.

**Fewer edges.** The generator reached 1,848 edges in 300 s after the fix against 2,098 before (`ch17-verify.txt`).
Not comparable as run: before, it ran alone on CPU 0 at 3,368 inputs/s; after, beside rfuzz on CPU 1, at 1,946/s
(half the inputs). The code also changed (8,851 edges in all before, 8,841 after). Part of the gap may be recovery
code that only the bogus blocks reached; not measured.

## 7. A cookie that decodes with another MSS (SYN cookies)

The first version of `cookie::tests::forged_old_or_moved_cookies_fail` asserted that the right cookie with the
client's ISN plus one fails. It passed the check, with MSS 1440 instead of 1460. The layout adds the client's ISN to
the cookie, so ISN + 1 is index - 1, and any index below 4 is valid. Linux's layout (`secure_tcp_syn_cookie`) is
the same sum, so it has the same property. Harmless: it takes a valid cookie to start with, and the most it changes
is the MSS. The test now says so (index 2 for ISN + 1, invalid for ISN + 4).
