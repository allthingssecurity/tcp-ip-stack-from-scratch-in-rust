//! Chapter 9, flow control, end to end in virtual time: window scaling,
//! zero windows and the persist timer, Nagle, delayed ACKs and silly
//! window avoidance. A (10.0.0.1) plays the kernel's side, B is rnet.

use rnet::config::{Config, TcpConfig};
use rnet::eth::{self, MacAddr};
use rnet::ipv4::{self, Ipv4Header};
use rnet::sim::{Captured, Side, Sim, lab_configs};
use rnet::tcp::segment::{self, ACK, Header, PSH, SYN};
use rnet::tcp::{Seq, State};
use rnet::time::{Duration, Instant};
use rnet::{Error, FrameQueue, Ipv4Addr, SocketAddrV4, TcpHandle};

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const SEC: Duration = Duration::from_secs(1);
const MS: Duration = Duration::from_millis(1);

/// The TCP header and data length of a captured frame.
fn tcp_of(frame: &[u8]) -> Option<(Header, usize)> {
    let f = eth::Frame::parse(frame).ok()?;
    let (ip, payload) = Ipv4Header::parse(f.payload).ok()?;
    if ip.proto != ipv4::PROTO_TCP {
        return None;
    }
    let (h, data) = Header::parse(payload).ok()?;
    Some((h, data.len()))
}

/// Captured TCP segments from one side: (time, header, data length).
fn segments(sim: &Sim, from: Side) -> Vec<(Instant, Header, usize)> {
    sim.capture
        .iter()
        .filter(|c| c.from == from && !c.dropped)
        .filter_map(|c| tcp_of(&c.frame).map(|(h, n)| (c.at, h, n)))
        .collect()
}

/// Chapter 9's switches only: no SACK or timestamps (chapter 12), no
/// congestion window (chapter 11), so the window is the only limit.
fn flow(c: &mut Config) {
    c.tcp.sack = false;
    c.tcp.timestamps = false;
    c.tcp.cc = rnet::tcp::CcAlgo::None;
}

fn sim_with(a: impl FnOnce(&mut Config), b: impl FnOnce(&mut Config)) -> Sim {
    let (mut ca, mut cb) = lab_configs();
    flow(&mut ca);
    flow(&mut cb);
    a(&mut ca);
    b(&mut cb);
    Sim::new(ca, cb)
}

/// A connects from port 40000 to a listener on B's port 7.
fn connect(sim: &mut Sim) -> (TcpHandle, TcpHandle) {
    let l = sim.b.tcp_listen(7, 8).unwrap();
    let c = sim.a.tcp_connect(40000, SocketAddrV4::new(B, 7)).unwrap();
    let mut s = None;
    let ok = sim.run_until(5 * SEC, |sim| {
        if s.is_none() {
            s = sim.b.tcp_accept(l).ok();
        }
        s.is_some() && sim.a.tcp_state(c) == Ok(State::Established)
    });
    assert!(ok, "{}", sim.dump());
    (c, s.unwrap())
}

/// A 4 KiB receive buffer without window scaling: round numbers.
fn small(c: &mut Config) {
    c.tcp.recv_buf = 4096;
    c.tcp.window_scale = None;
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// A sends `data` to B, B reads everything as it comes; returns what B
/// got and the largest amount A had in flight at any step.
fn send_all(
    sim: &mut Sim,
    c: TcpHandle,
    s: TcpHandle,
    data: &[u8],
    limit: Duration,
) -> (Vec<u8>, u32) {
    let (mut sent, mut got, mut most) = (0, Vec::new(), 0);
    let mut buf = vec![0u8; 1 << 16];
    sim.run_until(limit, |sim| {
        if sent < data.len()
            && let Ok(n) = sim.a.tcp_send(c, &data[sent..])
        {
            sent += n;
        }
        most = most.max(sim.a.tcp_info(c).unwrap().unacked);
        while let Ok(n) = sim.b.tcp_recv(s, &mut buf) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got.len() == data.len()
    });
    (got, most)
}

#[test]
fn switches_from_text() {
    let mut t = TcpConfig::default();
    assert_eq!(t.window_scale, Some(7));
    t.apply("window_scale=off,delayed_ack=off,nagle=off,sws=off")
        .unwrap();
    assert_eq!((t.window_scale, t.delayed_ack), (None, None));
    assert!(!t.nagle && !t.sws);
    t.apply("window_scale=0,delayed_ack=200ms,ack_push=off")
        .unwrap();
    assert_eq!(t.window_scale, Some(0), "shift 0 is not off");
    assert_eq!(t.delayed_ack, Some(200 * MS));
    assert!(t.apply("window_scale=15").is_err(), "RFC 7323 2.3");
    t.apply("close_rst=off,tw_reuse=off,rfc1337=on").unwrap();
    assert!(!t.close_rst && !t.tw_reuse && t.rfc1337);
}

#[test]
fn window_scale_is_negotiated_and_used() {
    // 1 MiB buffers: with shift 7 the window field says 8192, a window
    // of 1 MiB, and more than 64 KiB is in flight at once.
    let big = |c: &mut Config| {
        c.tcp.recv_buf = 1 << 20;
        c.tcp.send_buf = 4 << 20;
    };
    let mut sim = sim_with(big, big);
    sim.delay = 5 * MS; // a 10 ms round trip: the window matters
    let (c, s) = connect(&mut sim);
    let syn = &segments(&sim, Side::A)[0].1;
    let syn_ack = &segments(&sim, Side::B)[0].1;
    assert_eq!(syn.options.window_scale, Some(7));
    assert_eq!(syn_ack.options.window_scale, Some(7));
    assert_eq!(syn.window, 65535, "a SYN's window is never scaled");
    assert_eq!(sim.a.tcp_info(c).unwrap().wscale, Some((7, 7)));
    let ack = segments(&sim, Side::A)[1].1;
    assert_eq!(ack.window, 8192, "1 MiB >> 7");
    let data = pattern(4 << 20);
    let (got, most) = send_all(&mut sim, c, s, &data, 10 * SEC);
    assert!(got == data);
    assert!(most > 500_000, "{most} bytes in flight");
    assert_eq!(sim.b.tcp_info(s).unwrap().snd_wnd, 1 << 20);
}

#[test]
fn no_scaling_unless_both_offer() {
    let mut sim = sim_with(|a| a.tcp.window_scale = None, |_| {});
    let (c, s) = connect(&mut sim);
    let syn_ack = &segments(&sim, Side::B)[0].1;
    // RFC 7323 2.2: the SYN-ACK carries the option only if the SYN did.
    assert_eq!(syn_ack.options.window_scale, None);
    assert_eq!(sim.b.tcp_info(s).unwrap().wscale, None);
    let data = pattern(300_000);
    let (got, most) = send_all(&mut sim, c, s, &data, 10 * SEC);
    assert!(got == data);
    assert!(most <= 65535, "{most}");
    // B's buffer is 256 KiB, but it can only say 65535.
    let w = segments(&sim, Side::B).iter().map(|x| x.1.window).max();
    assert_eq!(w, Some(65535));
}

/// Builds a frame from A to B holding `h`.
fn frame(h: &Header, data: &[u8]) -> Vec<u8> {
    let tl = segment::segment_len(&h.options, data.len());
    let ip = Ipv4Header::new(A, B, ipv4::PROTO_TCP, 64, tl);
    let mut f = vec![0u8; 14 + 20 + tl];
    let b_mac = MacAddr([2, 0, 0, 0, 0, 2]);
    let a_mac = MacAddr([2, 0, 0, 0, 0, 1]);
    eth::write_header(&mut f, b_mac, a_mac, 0x0800);
    ip.write(&mut f[14..]);
    segment::write(&mut f[34..], h, A, B, data);
    f
}

#[test]
fn a_shift_above_14_counts_as_14() {
    let (_, mut cfg) = lab_configs();
    cfg.arp
        .static_entries
        .push((A, MacAddr([2, 0, 0, 0, 0, 1])));
    let mut b = rnet::Stack::new(cfg);
    let l = b.tcp_listen(7, 8).unwrap();
    let mut q = FrameQueue::new(16, 1514);
    let mut syn = Header {
        src_port: 40000,
        dst_port: 7,
        seq: Seq(1000),
        flags: SYN,
        window: 65535,
        ..Header::default()
    };
    syn.options.mss = Some(1460);
    syn.options.window_scale = Some(15);
    let t = Instant::ZERO;
    b.receive(t, &frame(&syn, &[]), &mut q);
    let isn = q
        .pop_vec()
        .and_then(|f| tcp_of(&f).map(|(h, _)| h.seq))
        .expect("SYN-ACK");
    let ack = Header {
        seq: Seq(1001),
        ack: isn + 1,
        flags: ACK,
        window: 1,
        options: Default::default(),
        ..syn
    };
    b.receive(t, &frame(&ack, &[]), &mut q);
    let s = b.tcp_accept(l).unwrap();
    let i = b.tcp_info(s).unwrap();
    // RFC 7323 2.3: "MUST use 14 instead"; window 1 means 2^14 bytes.
    assert_eq!((i.wscale, i.snd_wnd), (Some((14, 7)), 1 << 14));
}

#[test]
fn zero_window_probes_back_off_and_never_give_up() {
    // B reads nothing for 100 s. A's probes, one byte of new data each
    // (RFC 9293 3.8.6.1), go out after an RTO, then twice as far apart
    // up to the 60 s ceiling, and B answers each, so A stays (MUST-37).
    let mut sim = sim_with(|_| {}, small);
    let (c, s) = connect(&mut sim);
    let data = pattern(20_000);
    let mut sent = 0;
    sim.run_until(100 * SEC, |sim| {
        if let Ok(n) = sim.a.tcp_send(c, &data[sent..]) {
            sent += n;
        }
        false
    });
    let probes: Vec<(Instant, Header, usize)> = segments(&sim, Side::A)
        .into_iter()
        .filter(|x| x.2 == 1)
        .collect();
    let ms = |p: &(Instant, Header, usize)| (p.0.micros() + 500) / 1000;
    let at: Vec<u64> = probes.iter().map(ms).collect();
    let gaps: Vec<u64> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, [2000, 4000, 8000, 16000, 32000], "{at:?}");
    let zero = segments(&sim, Side::B)
        .iter()
        .find(|x| x.1.window == 0)
        .map(|x| x.0)
        .unwrap();
    let first = probes[0].0 - zero;
    assert!(first >= SEC && first < SEC + 2 * MS, "{first:?}");
    let i = sim.b.tcp_info(s).unwrap();
    assert_eq!(i.unread, 4096, "the probe bytes were not taken");
    assert_eq!(sim.a.tcp_state(c), Ok(State::Established));
    // Six probes, and one forced segment before them (SWS avoidance
    // held the last 1176 bytes of the window until the timer fired).
    assert_eq!(sim.a.stats().tcp_window_probes, 7);
    // Reading opens the window; the rest follows, nothing lost.
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    sim.run_until(10 * SEC, |sim| {
        if sent < data.len()
            && let Ok(n) = sim.a.tcp_send(c, &data[sent..])
        {
            sent += n;
        }
        while let Ok(n) = sim.b.tcp_recv(s, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        got.len() == data.len()
    });
    assert!(got == data, "{} of {}", got.len(), data.len());
}

#[test]
fn a_probe_recovers_a_lost_window_update() {
    // The window update after B reads is lost: before chapter 9 the
    // connection stalled for ever; the persist timer's next probe finds
    // the open window, and the probe's byte is taken.
    let mut sim = sim_with(|_| {}, small);
    let (c, s) = connect(&mut sim);
    let data = pattern(10_000);
    let mut sent = 0;
    sim.run_until(2 * SEC, |sim| {
        if let Ok(n) = sim.a.tcp_send(c, &data[sent..]) {
            sent += n;
        }
        false
    });
    assert_eq!(sim.a.tcp_info(c).unwrap().snd_wnd, 0);
    // Drop B's next segment: the window update.
    let mut dropped = false;
    sim.drop = Some(Box::new(move |x: &Captured| {
        let hit = !dropped && x.from == Side::B && tcp_of(&x.frame).is_some();
        dropped |= hit;
        hit
    }));
    let mut buf = [0u8; 8192];
    assert_eq!(sim.b.tcp_recv(s, &mut buf), Ok(4096));
    let t0 = sim.now;
    let probes = sim.a.stats().tcp_window_probes;
    let mut got = buf[..4096].to_vec();
    sim.run_until(10 * SEC, |sim| {
        if sent < data.len()
            && let Ok(n) = sim.a.tcp_send(c, &data[sent..])
        {
            sent += n;
        }
        while let Ok(n) = sim.b.tcp_recv(s, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        got.len() == data.len()
    });
    assert!(got == data);
    // It took one probe, the first after the zero window.
    assert!(sim.now - t0 < SEC, "{:?}", sim.now - t0);
    assert_eq!(sim.a.stats().tcp_window_probes, probes + 1);
}

#[test]
fn unanswered_probes_end_the_connection() {
    let mut sim = sim_with(|a| a.tcp.retries = 3, small);
    let (c, _s) = connect(&mut sim);
    let data = pattern(10_000);
    let mut sent = 0;
    sim.run_until(2 * SEC, |sim| {
        if let Ok(n) = sim.a.tcp_send(c, &data[sent..]) {
            sent += n;
        }
        false
    });
    // B vanishes once its window is shut.
    assert_eq!(sim.a.tcp_info(c).unwrap().snd_wnd, 0);
    let t0 = sim.now;
    sim.drop = Some(Box::new(|x: &Captured| x.from == Side::B));
    sim.run_for(60 * SEC);
    let mut buf = [0u8; 4];
    assert_eq!(sim.a.tcp_recv(c, &mut buf), Err(Error::TimedOut));
    // Three probes go unanswered; the next expiry gives up.
    let late = segments(&sim, Side::A).iter().filter(|x| x.0 > t0).count();
    assert_eq!(late, 3);
}

/// Write-write-read from A to B's echo-like reply server: A writes 50
/// bytes, lets them go, writes 50 more; B answers 100 bytes once it has
/// 100. Returns how long each of `n` requests took.
fn wwr(sim: &mut Sim, c: TcpHandle, s: TcpHandle, n: usize) -> Vec<Duration> {
    let mut times = Vec::new();
    let mut buf = [0u8; 256];
    for _ in 0..n {
        let t0 = sim.now;
        sim.a.tcp_send(c, &[b'h'; 50]).unwrap();
        // One step: the first write goes out alone.
        sim.step();
        sim.a.tcp_send(c, &[b'b'; 50]).unwrap();
        let (mut req, mut back) = (0, 0);
        sim.run_until(SEC, |sim| {
            while let Ok(k) = sim.b.tcp_recv(s, &mut buf) {
                req += k;
            }
            if req >= 100 {
                sim.b.tcp_send(s, &[b'r'; 100]).unwrap();
                req -= 100;
            }
            while let Ok(k) = sim.a.tcp_recv(c, &mut buf) {
                back += k;
            }
            back == 100
        });
        times.push(sim.now - t0);
    }
    times
}

#[test]
fn nagle_meets_delayed_ack() {
    // B delays ACKs like Linux (40 ms, PSH or not): A's second write
    // waits for the ACK of its first. 40 ms per request.
    let linux = |b: &mut Config| b.tcp.ack_push = false;
    let mut sim = sim_with(|_| {}, linux);
    let (c, s) = connect(&mut sim);
    let t = wwr(&mut sim, c, s, 6);
    // The first request is quick: B's first ACK is a window update (its
    // SYN-ACK could offer 64 KiB, its buffer has 256), and updates are
    // not delayed. Then 40 ms each.
    assert!(t[0] < MS, "{t:?}");
    let stall = |d: &Duration| *d >= 40 * MS && *d < 41 * MS;
    assert!(t[1..].iter().all(stall), "{t:?}");
    // TCP_NODELAY on A: the second write leaves at once.
    sim.a.tcp_set_nodelay(c, true).unwrap();
    let t = wwr(&mut sim, c, s, 5);
    assert!(t.iter().all(|d| *d < MS), "{t:?}");
    assert!(sim.a.tcp_info(c).unwrap().nodelay);
}

#[test]
fn no_stall_when_push_is_acked_at_once() {
    // rnet's default: a segment with PSH is ACKed at the end of the
    // batch, so a Nagle sender is never kept waiting.
    let mut sim = sim_with(|_| {}, |_| {});
    let (c, s) = connect(&mut sim);
    let t = wwr(&mut sim, c, s, 5);
    assert!(t.iter().all(|d| *d < MS), "{t:?}");
    assert_eq!(sim.b.stats().tcp_delayed_acks, 0);
}

#[test]
fn delayed_ack_timer_and_every_second_segment() {
    let linux = |b: &mut Config| b.tcp.ack_push = false;
    let mut sim = sim_with(|_| {}, linux);
    let (c, _s) = connect(&mut sim);
    let n0 = segments(&sim, Side::B).len();
    // One small segment: B's ACK waits 40 ms.
    sim.a.tcp_send(c, b"x").unwrap();
    let t0 = sim.now;
    sim.run_for(SEC);
    let acks = segments(&sim, Side::B);
    assert_eq!(acks.len(), n0 + 1);
    let waited = acks[n0].0 - t0;
    // 40 ms after it arrived, which is 100 us after it left.
    assert_eq!(waited, 40 * MS + Duration::from_micros(100));
    assert_eq!(sim.b.stats().tcp_delayed_acks, 1);
    // Two full segments: B ACKs the second at once.
    sim.a.tcp_send(c, &pattern(2 * 1460)).unwrap();
    let t1 = sim.now;
    sim.run_for(SEC);
    let acks = segments(&sim, Side::B);
    assert_eq!(acks.len(), n0 + 2, "one ACK for both");
    assert!(acks[n0 + 1].0 - t1 < MS);
}

/// A sends `n` bytes to B, which reads at most `chunk` bytes every
/// 10 ms. Returns A's data segment sizes and how far each of B's
/// segments moved the right edge of its window (ACK + window).
fn slow_reader(sws: bool, n: usize, chunk: usize) -> (Vec<usize>, Vec<i32>) {
    let set = |c: &mut Config| {
        c.tcp.recv_buf = 8192;
        c.tcp.sws = sws;
        c.tcp.window_scale = None;
    };
    let mut sim = sim_with(set, set);
    let (c, s) = connect(&mut sim);
    let data = pattern(n);
    let (mut sent, mut got) = (0, 0);
    let mut buf = vec![0u8; chunk];
    // The reader wakes every 10 ms; in between the stacks run.
    for _ in 0..100_000 {
        sim.run_until(10 * MS, |sim| {
            if sent < n
                && let Ok(k) = sim.a.tcp_send(c, &data[sent..])
            {
                sent += k;
            }
            false
        });
        if let Ok(k) = sim.b.tcp_recv(s, &mut buf) {
            got += k;
        }
        if got == n {
            break;
        }
    }
    assert_eq!(got, n);
    let sizes = segments(&sim, Side::A)
        .iter()
        .filter(|x| x.2 > 0)
        .map(|x| x.2)
        .collect();
    let edges: Vec<u32> = segments(&sim, Side::B)
        .iter()
        .skip(1)
        .map(|x| x.1.ack.0.wrapping_add(u32::from(x.1.window)))
        .collect();
    let moves = edges.windows(2).map(|w| w[1].wrapping_sub(w[0]) as i32);
    (sizes, moves.collect())
}

#[test]
fn silly_window_syndrome_and_its_cure() {
    // The reader takes 100 bytes every 10 ms. Without SWS avoidance A
    // sends whatever window B offers: each time B's window reopens by
    // 1500 bytes, a full segment and a 40-byte one.
    let (sizes, moves) = slow_reader(false, 30_000, 100);
    let tiny = sizes.iter().filter(|&&n| n < 100).count();
    assert!(tiny >= 10, "{tiny} tiny segments of {}", sizes.len());
    assert!(moves.iter().all(|&w| w >= 0), "never to the left");
    // With it, A sends full segments only (the last one aside), and B
    // moves its right edge by a segment or more, never less.
    let (sizes, moves) = slow_reader(true, 30_000, 100);
    let short = sizes[..sizes.len() - 1].iter().filter(|&&n| n < 1460);
    assert_eq!(short.count(), 0, "{sizes:?}");
    assert!(moves.iter().all(|&w| w == 0 || w >= 1460), "{moves:?}");
}

#[test]
fn psh_marks_the_end_of_each_write() {
    let mut sim = sim_with(|_| {}, |_| {});
    let (c, _s) = connect(&mut sim);
    sim.a.tcp_send(c, &pattern(3000)).unwrap();
    sim.run_for(SEC);
    let flags: Vec<bool> = segments(&sim, Side::A)
        .iter()
        .filter(|x| x.2 > 0)
        .map(|x| x.1.has(PSH))
        .collect();
    assert_eq!(flags, [false, false, true]);
}
