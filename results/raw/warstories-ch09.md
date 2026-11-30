# War stories, chapter 9

## 1. SWS avoidance on, and still 55 runts of 52 bytes

**What happened.** `run.sh` section 5: a reader on rnet takes 100 bytes every 10 ms (`rflow serve slowread 100`,
16 KiB buffer, no window scaling) while the kernel sends 100,000 bytes. With rnet's receiver-side silly window
avoidance on, the kernel still sent 55 segments of 52 bytes next to 66 full ones, and rnet's windows alternated
`win 0` / `win 1500` (`ch09-sws-before.txt`). With avoidance off the picture was the same (54 runts).

**Cause.** RFC 9293 3.8.6.2.2 opens the window in steps of min(RCV.BUFF/2, Eff.snd.MSS), and "the receiver must
use its own Eff.snd.MSS, making the assumption that it is the same as the sender's". rnet used its own MSS, 1460,
so the window opened at 1500 bytes (15 reads). But the kernel sends 1448 bytes per segment, because timestamps
take 12 bytes of each header, and it filled each 1500-byte window with 1448 + 52: Linux's Nagle check (Minshall's
variant, `tcp_nagle_check()`) only holds a short segment while another short one is unacknowledged, and there was
none. Linux's own receiver avoids this: it estimates the peer's segment size from what arrives
(`icsk_ack.rcv_mss`) and, without window scaling, offers whole multiples of it (`window = rounddown(free_space,
mss)` in `__tcp_select_window()`, net/ipv4/tcp_output.c at v7.0).

**Fix.** `TcpSocket::rcv_mss` (the largest segment seen, our MSS before any data, at least 536) is the step for SWS
avoidance and for window_opened, and unscaled windows are rounded down to a multiple of it. The same run then shows
68 full segments, no runts, and windows of `win 0` / `win 1448` (`ch09-run.txt` section 5).

## 2. The first ACK after the handshake is a window update

**What happened.** In the simulator test of the Nagle/delayed-ACK stall, the first request was always fast (0.4
ms) and the others took 40 ms. On the wire the same: `kernel-delack` request 1 in 0.2 ms, the rest 40.4 ms.

**Cause.** Not a bug. The SYN-ACK's window is never scaled (RFC 7323 2.2), so rnet could offer only 65,535 bytes
there while its buffer holds 256 KiB. When the application reads the first data, `window_opened` sees a window more
than twice as large as the one last announced and sends a window update at the end of the batch, which acknowledges
the first 50 bytes too. Window updates are not delayed. Linux's first request is fast for another reason, quick-ACK
mode at the start of a connection.

## 3. Bigger windows, bigger bursts: rnet dropped its own segments

**What happened.** The first measuring runs of `tput.sh` part 2 (rnet sending 20 MB to the kernel with window
scaling and without a congestion window, `cc=none`), at 17:39 UTC: four runs of five took over 5 s instead of
0.2 s, with up to 281,837 retransmissions, and rnet's counter `tx_no_room` showed up to 273,810 frames dropped
(window_scale=7 runs 1 to 5: 117.2, 31.7, 29.1, 29.3, 29.3 Mbit/s; `ch09-tput-before.txt`).

**Cause.** With the kernel's window at several MB, rnet's `tcp_flush` produced bursts of hundreds of segments per
poll, more than the TAP device's transmit queue (256 frames, `TX_SLOTS` in dev/tap.rs) holds. Frames that found no
room were dropped after TCP had counted them as sent, so every burst lost its tail, and without a congestion window
each timeout resent everything again (chapter 8's go-back). Without window scaling the kernel's window was 64 KB,
44 segments, and nothing overflowed.

**Fix (made while working on chapter 11, in the same days).** `Tx::room()` and a check in `tcp_flush`: when the device's
queue is full, TCP stops making segments and the rest waits for the next poll. The recorded run
(`ch09-tput.txt`, 19:20 UTC) shows 744 to 762 Mbit/s and no retransmissions.

## 4. tap0 drops what rnet does not read in time

**What happened.** `tput.sh` part 1, the kernel sending 20 MB to rnet with a 4 MiB window: 48 to 115 Mbit/s, with
1478 to 2762 kernel retransmissions per run (2474 to 2994 in the earlier runs), one per frame tap0 dropped (`tap0 dropped` = TX dropped of tap0).

**Cause.** The kernel's side of a TAP device queues frames for the reading process in a ring of `tx_queue_len`
(1000) frames; when rnet's single loop does not read them fast enough the kernel drops the excess, and CUBIC treats
each drop as congestion. With the window at 64 KB (no scaling) at most 44 segments were ever in flight and tap0
dropped nothing. This is a limit of the TAP path and of rnet's one-thread loop, measured, not a protocol bug.
