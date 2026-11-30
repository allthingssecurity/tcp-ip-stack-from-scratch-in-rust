# rnet: design (for chapters 6 to 19)

One page. Chapters 2 to 5 set these; change them only with a reason you write down here.

## Rules

- **Sans-I/O core.** `Stack` never reads a clock, a device or a random number. Time comes in as
  `rnet::time::Instant` (microseconds from an origin the caller picks); randomness from `Config::seed` through
  `rnet::rng::Rng` (SplitMix64). Three entry points move it:
  `receive(now, frame: &[u8], tx: &mut impl Tx)` (immediate answers go to `tx`),
  `poll(now, tx)` (timers and socket send queues), `poll_at() -> Option<Instant>` (`Instant::ZERO` = now).
- **Frames out through `Tx`.** `Tx::alloc(len) -> Option<&mut [u8]>` hands out one zeroed frame buffer; the stack
  writes the whole frame in place. `FrameQueue` (a ring of preallocated buffers) is the `Tx` of the TAP device and
  the simulator. Chapter 14's AF_XDP device implements `Tx` over UMEM frames.
- **Devices lend frames.** `dev::Device::recv(budget, &mut |frame, tx| ..)` lends each received frame and the
  transmit side together, so an answer is written while the request is still borrowed; `flush()` sends;
  `AsRawFd` for poll(2). TAP is `dev::Tap`, AF_XDP `dev::Xsk` (chapter 14); `dev::NetDev` is whichever one
  `--dev` names (`tap0`, `tap:NAME`, `xsk:IFACE:QUEUE[:zc|copy]`), and `NetArgs::open` returns it, so apps run on
  both unchanged.
- **`unsafe` only in `dev/`** (crate-level `#![deny(unsafe_code)]`, `#[allow]` on `mod dev`), each block with
  `// SAFETY:`. Parsers never panic: they return `Result`/`Option`; reads go through `wire::be16/be32/ip`.
- **Sockets are handles** into `socket::Slab<T>` tables the stack owns (index + generation, so a stale handle
  misses). Typed: `UdpHandle`, `IcmpHandle`; add `TcpHandle` and `Slab<TcpSocket>` the same way. Socket calls only
  queue; `poll` sends. Errors are `socket::Error` (`WouldBlock`, `Unreachable{from, code}`, ...).
- **Switches in `Config`** (`config.rs`): build with `Config { x, ..Config::default() }`. Add `pub tcp: TcpConfig`
  with `Default` values a Linux peer expects; each chapter's run.sh sets the switches it shows.
- **Trace**: `Config::trace` 1/2/3 = tcpdump `-n` / `-v` / `-e`. `trace::describe(frame, Detail)` decodes raw
  bytes (it already prints TCP as `Flags [S.], seq N, ack N, win N, length N`, absolute numbers like `tcpdump -S`;
  add options there). The driver prints `unix-time In|Out text`, the same clock as `tcpdump -tt`.
- **Counters**: `stats::Stats`, one field per reason (the `counters!` list); `--stats` prints the non-zero ones.

## Module map (`src/`)

| Module | What | Part II hook |
|---|---|---|
| `time`, `rng`, `wire` | Instant/Duration, seeded PRNG, bounds-checked big-endian reads | ISN secret from `Rng` |
| `buf` | `Tx` trait, `FrameQueue` | |
| `config`, `stats`, `trace` | switches, counters, tcpdump-style lines | `TcpConfig`, TCP counters |
| `eth`, `arp` | Ethernet II, ARP packet + cache (queue while resolving, 1 request/s, 3 tries) | |
| `ipv4/{mod,route,frag}` | header + checksum, `decrement_ttl` (RFC 1624), two-entry routing table, reassembly (4 at once, 16 KiB, overlap = drop all, 30 s) and fragmentation | |
| `checksum` | RFC 1071 sum, pseudo-header, RFC 1624 `update` | TCP checksum uses `pseudo_header` |
| `icmp`, `udp` | messages, echo, errors (quote up to 576 bytes, as Linux) | |
| `socket` | `Slab`, handles (`TcpHandle` too), `Error` (TCP adds `ConnectionRefused`, `ConnectionReset`, `TimedOut`, `NotConnected`, `Closed`), UDP/ICMP socket structs | done: see TCP below |
| `stack` | `Stack`: receive/poll/poll_at, socket API, `send_ip` (pub(crate): route, ARP, fragment) | done: `deliver()` calls `tcp_input`, `icmp_error_input` has a TCP arm; TCP's half is the child module `stack/tcp.rs` |
| `dev/{mod,tap,xsk,net}` | `Device` trait, `Tap`, `Xsk` (UMEM + 4 rings, explicit zero-copy or copy, joins the XSKMAP that `xdp/loader` pins), `NetDev`/`DevSpec`, `wait_readable` (poll(2)), `random_seed` (getrandom), `default_sigpipe` (apps call it first) | ch15: one `Xsk` per queue |
| `run` | driver loop `run(dev, stack, clock, app)`, `Step`, `Clock`, common CLI flags (`parse_args`, `NET_USAGE`) | ch13's executor replaces `run` for async apps |
| `exec/{mod,task,timer,tcp,driver,sim}` | chapter 13's single-threaded executor: `Executor::new(driver, stack)`, `block_on`, `Net` (spawn, sleep, timeout, listen, connect, `with_stack`), `TcpListener`/`TcpStream` (accept, read, write, write_all, shutdown, close as futures), timers in a `BTreeMap`, wakers via std's `Wake` (no `unsafe`); `Driver` trait with `DevDriver` (device + clock + poll(2)) and `SimDriver` (virtual time against a peer stack) | ch15: one executor per core; ch18: `SimDriver` |
| `sim` | two stacks + a wire in virtual time: `Sim::pair()`, `step`, `run_for`, `run_until(limit, done)`, `drop`/`jitter`/`mangle` hooks, `Faults` (seeded loss, dup, reorder, bit flips), `set_queue_slots`, `app_wake`, `capture`, `dump()`; `run_until` runs its closure between receive and poll, like the driver. `sim/check.rs` (wire rules), `sim/seeded.rs` (seed -> plan -> checked run), `sim/script.rs` (packetdrill-style scripts, `Target`, `RnetTarget`) | done (ch18): apps `rsim`, `rdrill` |

XDP crates (`xdp/`, chapter 14, each its own workspace so rnet's build never touches Aya): `xdp/ebpf` (the XDP
program `steer`, aya-ebpf =0.2.1, built with `RUSTC_BOOTSTRAP=1`), `xdp/loader` (`rnet-xdp attach|detach|status`,
aya =0.14.0); `xdp/build.sh` builds both. Google Cloud: `--prefix 32 --gw GW --gw-mac MAC` (a static neighbour,
`ArpConfig::static_entries`): rnet never ARPs there.

Apps (`apps/`, std + rnet only): `rdump` (print frames), `rping`, `recho` (UDP echo; TCP in Part II), `rdns`.
Tests: unit tests per module, `tests/loopback.rs` (A = 10.0.0.1 plays the kernel, B = rnet 10.0.0.2).
`./check.sh`: fmt, clippy `-D warnings`, tests, release build. Run it before you finish, plus every earlier
chapter's run.sh your change could affect.

## Defaults (match the lab and Linux)

10.0.0.2/24, MAC 02:00:00:00:00:02, gateway 10.0.0.1, MTU 1500 (TAP; 1460 on Google Cloud's NIC), TTL 64, DF on
every packet that fits, ephemeral UDP ports 49152-65535 chosen at random, ARP entry lifetime 60 s.

## TCP (chapters 6 to 8; for chapters 9 to 19)

Code: `src/tcp/` (the protocol, no I/O) and `src/stack/tcp.rs` (the stack's half: demultiplexing, socket calls,
sending). Tests: `tests/tcp.rs` (two stacks in virtual time; add yours there or in a new `tests/tcpNN.rs`).

| File | What | Who extends it |
|---|---|---|
| `tcp/seq.rs` | `Seq(u32)`: `lt/le/gt/ge/in_range/max/min`, `+ u32`, `a - b -> u32`. No `PartialOrd`, on purpose | |
| `tcp/segment.rs` | `Header::parse` / `parse_checked` (never panic), `Options` (MSS, wscale, sackOK, TS, 4 SACK blocks; parsed and written in Linux's layout), `write`, `segment_len` | ch17 fuzzes `parse`/`parse_options` |
| `tcp/state.rs` | `State` (RFC names), `is_synchronized`, `receives_data` | |
| `tcp/isn.rs` | `siphash24`, `IsnGen`: `M (4 us clock) + SipHash(4-tuple, key)`; key from `Config::seed` through its own `Rng`; `TcpConfig::isn` fixes it | ch17 SYN cookies can reuse `siphash24` |
| `tcp/rto.rs` | `RttEstimator`: RFC 6298 2.2/2.3, floor/ceiling, `back_off`, `reset` (5.7) | ch12: samples from timestamps |
| `tcp/send.rs` | `SendBuf` (bytes from SND.UNA), `Sent` records (seq, end, time, retransmitted) | ch12: SACK scoreboard next to `sent` |
| `tcp/recv.rs` | `RecvBuf`: in-order bytes + reassembly queue (sorted, merged, 32 pieces max), `ooo_blocks()` | ch12: SACK blocks from `ooo_blocks` |
| `tcp/cc.rs` | `CongestionControl` trait (`cwnd`, `ssthresh`, `init`, `on_ack(&Ack)`, `on_fast_retransmit`, `on_recovery_end`, `on_timeout(now, flight, again)`, `partial_ack_continues`), `CcAlgo::{None, Reno, NewReno, Cubic}`, `cc::new(algo, iw)` | done (ch11) |
| `tcp/sack.rs` | `Scoreboard` (sender: SACKed ranges above SND.UNA, `update`, `ack_to`, `lost_below` = RFC 6675 IsLost), `Reported` (receiver: blocks newest first, RFC 2018 4) | done (ch12) |
| `tcp/tcb.rs` | `TcpSocket` (the TCB): `input` (RFC 9293 3.10.7 in order), `on_timer`, `next_segment` (what to send), the user calls, `TcpInfo`, `Inject` | everyone |

**How a segment flows.** `Stack::tcp_input` parses with the checksum, looks up `conns[(local, remote)]`, else
`listeners[port]` (a SYN makes a child `TcpSocket::from_syn` in SYN-RECEIVED), else answers RST (3.10.7.1). After
`TcpSocket::input`, `tcp_after` traces state changes (`Dir::Event` lines: `local > remote: FROM -> TO`), moves a
child that reached ESTABLISHED to its listener's `accept_queue`, sends what `next_segment` returns (Mode::Receive:
everything except an ACK that may wait), and frees a socket that is CLOSED and not `owned`. `Stack::poll` runs
`on_timer` and `next_segment` (Mode::Poll) for every socket; `poll_at` is `ZERO` while `output_ready(Poll)`.
`output_ready` and `build_segment` must agree, or the driver spins: add a predicate to both when you add output.

**Output order in `build_segment`:** pending RST, injected segments, SYN/SYN-ACK (new or again), retransmission
(`rtx_next..rtx_end`), new data (`data_room()`: min(peer window, cwnd room, MSS), minus what Nagle and SWS hold),
a segment forced by the persist timer (`persist_due`), FIN, pure ACK. Every segment with ACK set carries RCV.NXT and
the window, and clears `ack_now`/`ack_due`/`ack_delayed`. When nothing is left, `next_segment` calls
`update_persist`.

**ACK policy (ch09):** out-of-order data, data that fills a gap, duplicates and FIN are ACKed at once (in
receive); in-order data once more than one full segment is unacknowledged (`unacked_bytes > our_mss`); a segment
with PSH at the end of the batch (`ack_push`, so a Nagle sender never waits and an answer made at once still
carries the ACK); anything else waits for the delayed-ACK timer (`delayed_ack`, 40 ms, `ack_deadline`).
`delayed_ack=off` gives chapters 6 to 8's rule (every second segment at once, the rest at the end of the batch).

**Flow control (ch09):** window scaling (`window_scale`, offered shift 7; `take_peer_wscale`, `peer_window` for
every peer window, `rcv_wscale` for ours; SYN windows unscaled); the receive window in `window_now()` (right edge
never left by more than one scale unit, `adv_edge` = furthest edge announced, accepted up to it; receiver SWS:
move the edge by min(buf/2, `rcv_mss()`), unscaled windows rounded to `rcv_mss`); window updates in
`window_opened()` (Linux's `tcp_cleanup_rbuf` rule). Sender: `data_room()` = Nagle (Minshall's variant,
`snd_sml`, per socket `tcp_set_nodelay`) + sender SWS (RFC 9293 3.8.6.2.1); the persist timer
(`persist_deadline`, armed in `update_persist()` after every output pass when data waits, nothing is in flight and
`data_room()` is 0; interval RTO << backoff up to `rto_max`; fires `forced_segment()`: window-limited data, or one
byte of new data into a zero window that is not counted as sent, `probe_end`; `retries` unanswered probes end the
connection). `sws=off` turns both SWS halves off.

**Loss recovery now (ch08):** RFC 6298 timer (start on send if not running, restart on new ACK, stop when all is
acked, back off, `retries` limit, 3 s after a SYN timeout); Karn as Linux applies it (no sample from an ACK that
covers anything retransmitted; the oldest covered record gives the sample); fast retransmit on the third
duplicate ACK (RFC 5681 2 definition, Reno-style: recovery ends at the first new ACK); after a timeout everything
outstanding is resent ("go back", no SND.NXT rewind) and duplicate ACKs are ignored until SND.UNA passes the old
SND.NXT (RFC 6582 4). `pipe()` = in flight minus what waits to be resent; `cwnd_room()` lets one segment go when
the pipe is empty. **ch11**: implement the trait, fill in `in_fast_recovery`/`rto_recover` handling for NewReno
partial ACKs (`ack_new` is where a partial ACK is seen), and change the default `cc` to what Linux uses. With
`CcAlgo::None` a timeout resends the whole flight at once: chapter 8 shows that and points at chapter 11. While
the next hop's ARP is unresolved the timer is deferred, not fired (`defer_rto`, like Linux's
`skb_still_in_host_queue`), and segments that waited that long give no RTT sample.

**Loss recovery since ch11/ch12:** one recovery for all algorithms, the algorithm only keeps cwnd/ssthresh.
`pipe()` is RFC 6675's: in flight minus SACKed (without SACK: `dup_credit`, one SMSS per duplicate ACK, which is
RFC 5681's inflation and RFC 3042's limited transmit) minus lost-and-not-resent (`rtx_pending`). `cwnd_room()`
gives whole segments only. Fast recovery: `recover` (RFC 6582), partial ACKs in `partial_or_full` (NewReno resends
the next hole; Reno ends recovery), SACK holes via `mark_lost` (`rtx_end` up to the IsLost boundary, `rtx_seq`
skips SACKed ranges), RFC 6675 rescue retransmission (`rescue_ready`), lost retransmissions (`rtx_sent`,
`rtx_again`: Linux's pre-4.4 tcp_mark_lost_retrans rule). RTO: scoreboard cleared (RFC 2018 8), ssthresh kept
if fast recovery was under way (Linux's tcp_enter_loss). `Tx::room()` (default unlimited; FrameQueue/NetTx real):
`tcp_flush` stops when the device queue is full instead of dropping segments.

**Closing (ch10):** FIN after queued data (piggybacked on the last segment), FIN-WAIT-1/2, CLOSING, TIME-WAIT
(`time_wait` = 60 s like Linux; RFC says 2 x MSL), CLOSE-WAIT, LAST-ACK; `tcp_close` = shutdown + release, the
TCB lives on unowned; an unowned FIN-WAIT-2 times out after `fin_timeout`; `tcp_abort` sends RST|ACK. `close_rst`:
`release()` with unread data aborts (RST|ACK, `tcp_abort_on_close`), new data for a released socket in
FIN-WAIT-1/2 gets RST and closes (`tcp_abort_on_data`); `tcp_close` keeps a socket with a RST to send until the
next poll. `tw_reuse`: a SYN beyond RCV.NXT for a connection in TIME-WAIT, with a listener on the port, ends it and
opens a new one with ISS = old SND.NXT + 65537 (`TcpSocket::tw_reuse`, called first in `tcp_input`;
`tcp_listen_input` takes the ISS). `rfc1337`: ignore RSTs in TIME-WAIT. Not done: Linux's quick SYN retry after an
unacceptable ACK in SYN-SENT (warstories-ch10.md).

**RFC 5961 (ch07):** RST: exact RCV.NXT resets, in window gets a challenge ACK, outside is dropped; SYN in a
synchronized state: challenge ACK; ACK outside `SND.UNA - MAX.SND.WND ..= SND.NXT`: challenge ACK. Limit
`challenge_ack_limit` per `challenge_ack_interval` per socket (10 / 5 s). Out-of-window segments that carry
nothing get at most one ACK per `oow_ack_interval` (500 ms, Linux's tcp_invalid_ratelimit). `rfc5961 = false`
gives RFC 793's behaviour. **ch17**: SYN cookies hook is `tcp_listen_input` where `waiting >= backlog` drops the
SYN today; resource limits: `max_sockets`, `backlog`, `MAX_SEGMENTS` in recv.rs.

**ch12 (SACK, timestamps, done):** negotiated in `take_peer_options`/`syn_segment` (`sack_ok`, `ts_ok`: before
the handshake ends, what we offer). With timestamps `snd_mss` is 12 bytes smaller (RFC 6691, Linux's mss:1448);
`header()` adds TS to every ACK-bearing segment and SACK blocks (`sack_blocks_due`, 3 beside TS, 4 without);
`seg_room()` shrinks data for the blocks. TSval = ms clock + SipHash offset; TS.Recent by RFC 7323 4.3 (R3);
PAWS (`paws_fails`, before the window check, ACK rate-limited; segments without TS accepted, as Linux); RTT from
TSecr when Karn forbids a record sample (`ts_rtt`, not for segments that waited for ARP: `rtt_held`). Counters:
`tcp_sack_recoveries`, `tcp_rescue_retransmits`, `tcp_paws_rejected`; per connection `lost_retransmits`.
`TcpInfo` gained `ssthresh`, `in_recovery`, `sacked`, `sack`, `timestamps`.

**ch13 (executor, done):** every socket call is non-blocking: `WouldBlock` means "call again after the next
poll". The stack's one hook for the executor: `watch_tcp_events()` turns on a list of `TcpHandle`s, filled in
`tcp_after` (a segment arrived for the socket, or its state changed) and when a connection joins a listener's accept
queue; `tcp_events()` drains it. Off by default, so programs that never drain it collect nothing. Socket futures
try the call first and register their waker only on `WouldBlock` (no lost wakeups). The stack calls take no
`now`; `Tcp::now` holds the time of the last receive/poll for the calls that need one (`tcp_close`). Apps on the
executor: `rhttpd` (+ `rhttpd-k`, the same HTTP on kernel sockets) and `kvring` (+ `kvring-k`). `tests/exec.rs`.

**ch15 (one stack per core):** nothing is shared between stacks; `Tcp` holds its own tables, ISN key and port
generator. Choosing source ports so that RSS steers replies to our queue goes in `tcp_connect`'s port walk.
`tcp_poll` and `tcp_poll_at` visit every socket (O(n) per poll): fine to a few thousand; ch16 may need a timer
wheel and a ready list. Since ch16's patches (code/ch16-rginx/lead/): `Slab` insert/len are O(1) (free list),
`Tcp::children` counts each listener's unaccepted children, `tcp_poll` skips sockets with no timer due, nothing
to send and no transition (never a CLOSED unowned one, which `tcp_after` frees, nor one whose next output pass
arms the persist timer, `persist_unarmed()`: chapter 18's seeds found that hang), and starts each walk at
`Tcp::poll_next`, the first socket that found the device queue full last time (fairness under a full queue).

**ch18 (simulation, done):** `Sim::run_until` calls the closure between receive and poll, as the driver calls the
application; `Sim::drop` scripts loss, `Sim::jitter` adds per-frame delay (reordering), `Sim::mangle` with
`Faults::mangle(seed)` does all four faults; `tcp_inject` sends arbitrary segments on a connection.
`sim::check::Checker` checks every captured frame (checksums, no ACK of unsent data, window edge never back by a
scale unit, nothing past the peer's edge but a 1-byte probe, nothing after FIN, retransmissions repeat the bytes).
`sim::seeded::run(&Plan::random(seed, faults), ..)` adds the byte-stream check, "no retransmission on a clean wire",
the 900 s limit and "time keeps moving". `rsim --seeds A..B` / `--seed N --dump`; `rdrill [--target linux] FILE.pkt`
(scripts in `tests/scripts/`, the Linux target in `apps/rdrill/src/linux.rs` plays 10.0.0.2 on tap0). Write a new
`.pkt` for any behaviour you add or change; `tests/ch18_scripts.rs` runs them all in `cargo test`.
Its five fixes (code/ch18-testing/lead/, applied 2026-11-30): CLOSING sends queued data and the FIN; the send
window is taken from any ACK that moves SND.UNA (Linux's tcp_may_update_window), not only by WL1/WL2; a CLOSED
socket in `conns` is skipped by `tcp_input` (the segment goes to the listener or draws a RST); `rtx_again` is
trimmed at the entry that holds the segment sent; a data copy ending at RCV.NXT (after a lost ACK) sets TS.Recent.

**Switches** (`TcpConfig`, `--tcp k=v,k=v` on every app through `TcpConfig::apply`): implemented: `mss`,
`send_buf` (256 KiB), `recv_buf` (65535), `isn`, `syn_retries` 6, `synack_retries` 5, `retries` 15,
`rto_initial` 1 s, `rto_min` 1 s (RFC; Linux 200 ms), `rto_max` 60 s (RFC; Linux 120 s), `fast_retransmit`,
`dup_ack_threshold` 3, `rfc5961`, `challenge_ack_limit` 10, `challenge_ack_interval` 5 s, `oow_ack_interval`
500 ms, `time_wait` 60 s, `fin_timeout` 60 s. Chapter 11: `cc` cubic (`none`, `reno`, `newreno`), `init_cwnd`
10. Chapter 12: `sack` on, `timestamps` on. Chapter 9: `window_scale` 7 (`off` or 0-14),
`recv_buf` 256 KiB, `delayed_ack` 40ms (`off`), `ack_push` on, `nagle` on, `sws` on. Chapter 10: `close_rst` on,
`tw_reuse` on, `rfc1337` off. Chapter 17: `syn_cookies` overflow (`off`, `always`; Linux's tcp_syncookies=1).
Chapter 16: `max_time_wait` 32768. Chapter 15: `rss_ports`. (Chapters 6 to 8's run.sh pass what they need,
through `RNET_TCP`.)

**Apps:** `rnc` (nc: client, `-l` server, `-s N` generated bytes, `-e TEXT`, `-n`/`--gap` repeated connects from
one port, `--http` tiny HTTP responder, `--info` TcpInfo at the end, `-q` count only, `-t SECS` send for SECS
seconds, `--cwnd` print each change of cwnd/ssthresh/recovery), `recho -t` (TCP echo),
`rblind` (RFC 5961 probes against a real TCP via `tcp_inject`), `rflow` (chapters 9 and 10: the modes of
code/ref-kernel/reftool.py on rnet, `serve PORT MODE` / `connect HOST PORT MODE`, `--nodelay`, `--states` prints
the stack's state changes, `--linger` keeps the stack running after the end).

**Counters** (`--stats`): `tcp_rx/tx/bad/no_socket/rst_rx/rst_tx/active_opens/passive_opens/listen_drops/
out_of_window/oow_acks_suppressed/challenge_acks(_suppressed)/dup_acks_rx/retransmits/fast_retransmits/timeouts/
icmp_errors/delayed_acks/window_probes/abort_on_close/abort_on_data/tw_reused`; per connection
`TcpInfo::counters` (`--info` prints them like `ss -ti`).
