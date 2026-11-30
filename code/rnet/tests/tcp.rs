//! Part II's TCP, end to end: two rnet stacks on the simulated wire in
//! virtual time. A (10.0.0.1) plays the kernel's side of tap0, B is rnet.
//! Every test runs in milliseconds of real time, however many seconds of
//! retransmission timeouts it waits through.

use rnet::config::Config;
use rnet::eth::{self, MacAddr};
use rnet::ipv4::{self, Ipv4Header};
use rnet::sim::{Captured, Side, Sim, lab_configs};
use rnet::tcp::segment::{self, Header, RST, SYN};
use rnet::tcp::{Inject, Seq, State};
use rnet::time::{Duration, Instant};
use rnet::{Error, FrameQueue, Ipv4Addr, SocketAddrV4, Stack, TcpHandle};

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const SEC: Duration = Duration::from_secs(1);

/// The TCP lines of the capture, without timestamps.
fn tcp_lines(sim: &Sim) -> Vec<String> {
    sim.dump()
        .lines()
        .filter(|l| l.contains("Flags"))
        .map(|l| l.split_once(' ').map_or(l, |x| x.1).to_string())
        .collect()
}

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

/// The switches of chapters 6 to 8, for the tests that check their exact
/// segments: no window scaling (and a 64 KiB buffer), no delayed ACK,
/// Nagle or SWS avoidance (chapter 9), no SACK or timestamps (chapter
/// 12).
fn ch08(c: &mut Config) {
    let t = &mut c.tcp;
    t.recv_buf = 65535;
    t.window_scale = None;
    t.delayed_ack = None;
    t.nagle = false;
    t.sws = false;
    t.sack = false;
    t.timestamps = false;
}

fn sim_with(a: impl FnOnce(&mut Config), b: impl FnOnce(&mut Config)) -> Sim {
    let (mut ca, mut cb) = lab_configs();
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

/// Moves `data` from `from` to `to` over the connection (`tx` on one
/// side, `rx` on the other), reading as it arrives; returns what arrived.
fn transfer(
    sim: &mut Sim,
    from: Side,
    tx: TcpHandle,
    rx: TcpHandle,
    data: &[u8],
    limit: Duration,
) -> Vec<u8> {
    let to = if from == Side::A { Side::B } else { Side::A };
    let mut sent = 0;
    let mut got = Vec::new();
    let mut buf = vec![0u8; 65536];
    sim.run_until(limit, |sim| {
        if sent < data.len()
            && let Ok(n) = sim.stack(from).tcp_send(tx, &data[sent..])
        {
            sent += n;
        }
        while let Ok(n) = sim.stack(to).tcp_recv(rx, &mut buf) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got.len() == data.len()
    });
    got
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

#[test]
fn handshake_echo_and_close() {
    let mut sim = sim_with(ch08, ch08);
    let (c, s) = connect(&mut sim);
    let l = tcp_lines(&sim);
    let (ca, sb) = (sim.a.tcp_info(c).unwrap(), sim.b.tcp_info(s).unwrap());
    let (x, y) = (ca.iss.0, sb.iss.0);
    assert_eq!(l.len(), 3, "{l:#?}");
    assert_eq!(
        l[0],
        format!(
            "A>B IP 10.0.0.1.40000 > 10.0.0.2.7: Flags [S], seq {x}, \
             win 65535, options [mss 1460], length 0"
        )
    );
    assert_eq!(
        l[1],
        format!(
            "B>A IP 10.0.0.2.7 > 10.0.0.1.40000: Flags [S.], seq {y}, \
             ack {}, win 65535, options [mss 1460], length 0",
            x + 1
        )
    );
    assert_eq!(
        l[2],
        format!(
            "A>B IP 10.0.0.1.40000 > 10.0.0.2.7: Flags [.], ack {}, \
             win 65535, length 0",
            y + 1
        )
    );
    assert_eq!((ca.snd_mss, sb.snd_mss), (1460, 1460));
    // The SYN's round trip gave the first RTT sample, and it includes the
    // ARP round trip the SYN waited for (2 x 200 us). RFC 6298 2.4's
    // floor makes the RTO 1 s.
    assert_eq!(ca.srtt, Some(Duration::from_micros(400)));
    assert_eq!(ca.rto, SEC);

    // An echo: B answers in the same poll, so its ACK rides on the data.
    sim.a.tcp_send(c, b"hello").unwrap();
    let mut buf = [0u8; 64];
    let mut echoed = false;
    sim.run_until(SEC, |sim| {
        if !echoed && let Ok(n) = sim.b.tcp_recv(s, &mut buf) {
            sim.b.tcp_send(s, &buf[..n]).unwrap();
            echoed = true;
        }
        sim.a.tcp_info(c).unwrap().unread == 5
    });
    assert_eq!(sim.a.tcp_recv(c, &mut buf), Ok(5));
    assert_eq!(&buf[..5], b"hello");
    let l = tcp_lines(&sim);
    assert!(l[3].contains("Flags [P.], seq") && l[3].ends_with("length 5"));
    assert!(l[4].starts_with("B>A") && l[4].contains("Flags [P.]"));
    assert!(l[4].contains(&format!("ack {}", x + 6)));

    // A closes first: FIN, ACK; B reads EOF, closes: FIN, ACK.
    sim.a.tcp_shutdown(c).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.a.tcp_state(c), Ok(State::FinWait2));
    assert_eq!(sim.b.tcp_state(s), Ok(State::CloseWait));
    assert_eq!(sim.b.tcp_recv(s, &mut buf), Ok(0), "EOF");
    sim.b.tcp_close(s).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.a.tcp_state(c), Ok(State::TimeWait));
    assert!(sim.b.tcp_sockets().iter().all(|i| i.state == State::Listen));
    sim.a.tcp_close(c).unwrap();
    let left = sim.a.tcp_sockets();
    assert_eq!(left.len(), 1, "TIME-WAIT outlives the handle");
    sim.run_for(60 * SEC);
    assert!(sim.a.tcp_sockets().is_empty(), "gone after 60 s");
    let l = tcp_lines(&sim);
    let tail: Vec<&str> = l[l.len() - 4..]
        .iter()
        .map(|s| &s[..s.find(',').unwrap()])
        .collect();
    assert_eq!(
        tail,
        [
            "A>B IP 10.0.0.1.40000 > 10.0.0.2.7: Flags [F.]",
            "B>A IP 10.0.0.2.7 > 10.0.0.1.40000: Flags [.]",
            "B>A IP 10.0.0.2.7 > 10.0.0.1.40000: Flags [F.]",
            "A>B IP 10.0.0.1.40000 > 10.0.0.2.7: Flags [.]",
        ]
    );
}

#[test]
fn state_changes_are_traced() {
    let mut sim = sim_with(|_| {}, |b| b.trace = 1);
    connect(&mut sim);
    let t: Vec<String> = sim
        .b
        .take_trace()
        .into_iter()
        .filter(|l| l.dir == rnet::trace::Dir::Event)
        .map(|l| l.text)
        .collect();
    assert_eq!(
        t,
        [
            "10.0.0.2.7 > 0.0.0.0.0: CLOSED -> LISTEN",
            "10.0.0.2.7 > 10.0.0.1.40000: LISTEN -> SYN-RECEIVED",
            "10.0.0.2.7 > 10.0.0.1.40000: SYN-RECEIVED -> ESTABLISHED",
        ]
        .map(String::from)
    );
}

#[test]
fn closed_port_is_refused() {
    let mut sim = Sim::pair();
    let c = sim.a.tcp_connect(40001, SocketAddrV4::new(B, 9)).unwrap();
    sim.run_for(SEC);
    let x = sim.a.tcp_info(c).unwrap().iss.0;
    let l = tcp_lines(&sim);
    assert_eq!(
        l[1],
        format!(
            "B>A IP 10.0.0.2.9 > 10.0.0.1.40001: Flags [R.], seq 0, \
             ack {}, win 0, length 0",
            x + 1
        )
    );
    assert_eq!(sim.a.tcp_state(c), Ok(State::Closed));
    let mut buf = [0u8; 4];
    assert_eq!(sim.a.tcp_recv(c, &mut buf), Err(Error::ConnectionRefused));
    assert_eq!(sim.b.stats().tcp_no_socket, 1);
}

#[test]
fn syn_retries_back_off_then_give_up() {
    let mut sim = Sim::pair();
    sim.drop = Some(Box::new(|c: &Captured| tcp_of(&c.frame).is_some()));
    let c = sim.a.tcp_connect(40002, SocketAddrV4::new(B, 7)).unwrap();
    sim.run_for(200 * SEC);
    let syns: Vec<u64> = sim
        .capture
        .iter()
        .filter(|c| tcp_of(&c.frame).is_some_and(|(h, _)| h.has(SYN)))
        .map(|c| c.at.micros() / 1000)
        .collect();
    // RFC 6298: 1 s, then doubling, capped at 60 s (RFC 6298 2.5).
    assert_eq!(syns, [0, 1000, 3000, 7000, 15000, 31000, 63000]);
    let mut buf = [0u8; 4];
    assert_eq!(sim.a.tcp_recv(c, &mut buf), Err(Error::TimedOut));
    assert_eq!(sim.a.stats().tcp_timeouts, 7);
}

#[test]
fn simultaneous_open() {
    let mut sim = sim_with(|a| a.trace = 1, |_| {});
    let a = sim.a.tcp_connect(7000, SocketAddrV4::new(B, 7001)).unwrap();
    let b = sim.b.tcp_connect(7001, SocketAddrV4::new(A, 7000)).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.a.tcp_state(a), Ok(State::Established));
    assert_eq!(sim.b.tcp_state(b), Ok(State::Established));
    let flags: Vec<String> = tcp_lines(&sim)
        .iter()
        .map(|l| {
            let f = &l[l.find("Flags").unwrap()..];
            format!("{} {}", &l[..3], &f[..f.find(']').unwrap() + 1])
        })
        .collect();
    // ARP crosses first, then both SYNs, then both SYN-ACKs (Figure 7 of
    // RFC 9293), and the ACKs each side sends for the other's.
    assert_eq!(
        flags,
        [
            "A>B Flags [S]",
            "B>A Flags [S]",
            "A>B Flags [S.]",
            "B>A Flags [S.]",
            "A>B Flags [.]",
            "B>A Flags [.]",
        ]
    );
    let moves: Vec<String> = sim
        .a
        .take_trace()
        .into_iter()
        .filter(|l| l.dir == rnet::trace::Dir::Event)
        .map(|l| l.text.split(": ").nth(1).unwrap().to_string())
        .collect();
    assert_eq!(
        moves,
        [
            "CLOSED -> SYN-SENT",
            "SYN-SENT -> SYN-RECEIVED",
            "SYN-RECEIVED -> ESTABLISHED"
        ]
    );
    // Data flows both ways afterwards.
    assert_eq!(
        transfer(&mut sim, Side::A, a, b, b"ping", SEC),
        b"ping".to_vec()
    );
}

#[test]
fn sequence_numbers_wrap() {
    let isn = |c: &mut Config| c.tcp.isn = Some(u32::MAX - 1000);
    let mut sim = sim_with(isn, isn);
    let (c, s) = connect(&mut sim);
    let data = pattern(300_000);
    let got = transfer(&mut sim, Side::A, c, s, &data, 10 * SEC);
    assert!(got == data, "{} of {} bytes", got.len(), data.len());
    sim.run_for(SEC); // the last ACKs
    let info = sim.a.tcp_info(c).unwrap();
    assert_eq!(info.snd_una, Seq(u32::MAX - 1000) + 1 + 300_000);
    assert!(info.snd_una.0 < 300_000, "crossed zero");
    // Nothing was lost or retransmitted on the way through the wrap.
    assert_eq!(sim.a.stats().tcp_retransmits, 0);
    assert_eq!(sim.b.stats().tcp_out_of_window, 0);
}

fn rst(seq: Seq) -> Inject {
    Inject {
        seq,
        ack: Seq(0),
        flags: RST,
        window: 0,
        data: Vec::new(),
    }
}

#[test]
fn rfc5961_challenge_acks() {
    let mut sim = sim_with(ch08, ch08);
    let (c, s) = connect(&mut sim);
    let nxt = sim.b.tcp_info(s).unwrap().rcv_nxt;
    // A blind RST: in the window, but not at RCV.NXT.
    sim.a.tcp_inject(c, rst(nxt + 1000)).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.b.tcp_state(s), Ok(State::Established));
    assert_eq!(sim.b.stats().tcp_challenge_acks, 1);
    let l = tcp_lines(&sim);
    assert!(l[l.len() - 2].contains("Flags [R]"));
    let last = &l[l.len() - 1];
    assert!(last.starts_with("B>A") && last.contains("Flags [.]"));
    // A has nothing to reset: the challenge ACK acknowledges what it has.
    assert_eq!(sim.a.tcp_state(c), Ok(State::Established));
    // Out of the window: dropped without a word.
    sim.a.tcp_inject(c, rst(nxt + 70_000)).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.b.stats().tcp_challenge_acks, 1);
    // A SYN on an established connection: a challenge ACK too.
    let mut syn = rst(nxt + 5);
    syn.flags = SYN;
    sim.a.tcp_inject(c, syn).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.b.stats().tcp_challenge_acks, 2);
    assert_eq!(sim.b.tcp_state(s), Ok(State::Established));
    // A burst of 30 guesses: at most 10 answers in 5 seconds.
    sim.run_for(5 * SEC);
    for i in 0..30 {
        sim.a.tcp_inject(c, rst(nxt + 100 * (i + 1))).unwrap();
    }
    sim.run_for(SEC);
    assert_eq!(sim.b.stats().tcp_challenge_acks, 12);
    assert_eq!(sim.b.stats().tcp_challenge_acks_suppressed, 20);
    // The exact sequence number resets.
    sim.a.tcp_inject(c, rst(nxt)).unwrap();
    sim.run_for(SEC);
    let mut buf = [0u8; 4];
    assert_eq!(sim.b.tcp_recv(s, &mut buf), Err(Error::ConnectionReset));
}

#[test]
fn rfc793_resets_on_any_rst_in_the_window() {
    let mut sim = sim_with(|_| {}, |b| b.tcp.rfc5961 = false);
    let (c, s) = connect(&mut sim);
    let nxt = sim.b.tcp_info(s).unwrap().rcv_nxt;
    sim.a.tcp_inject(c, rst(nxt + 1000)).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.b.tcp_state(s), Ok(State::Closed));
}

/// Drops the `n`th data segment A sends (counting from 0, every
/// transmission counted), `times` times in a row.
fn drop_data_from_a(n: usize, times: usize) -> rnet::sim::DropFn {
    let mut seen = 0;
    let mut dropped = 0;
    let mut target: Option<Seq> = None;
    Box::new(move |c: &Captured| {
        let Some((h, len)) = tcp_of(&c.frame) else {
            return false;
        };
        if c.from != Side::A || len == 0 {
            return false;
        }
        if target.is_none() {
            if seen == n {
                target = Some(h.seq);
            }
            seen += 1;
        }
        if target == Some(h.seq) && dropped < times {
            dropped += 1;
            return true;
        }
        false
    })
}

#[test]
fn one_loss_fast_retransmit() {
    let mut sim = Sim::pair();
    let (c, s) = connect(&mut sim);
    sim.drop = Some(drop_data_from_a(4, 1));
    let data = pattern(20 * 1460);
    let got = transfer(&mut sim, Side::A, c, s, &data, 5 * SEC);
    assert!(got == data);
    let st = sim.a.stats();
    assert_eq!((st.tcp_fast_retransmits, st.tcp_timeouts), (1, 0));
    assert_eq!(st.tcp_retransmits, 1);
    // B acknowledged each segment after the hole at once, with the same
    // ACK: the duplicate ACKs.
    assert!(st.tcp_dup_acks_rx >= 3, "{}", st.tcp_dup_acks_rx);
    // The loss cost about one round trip, not a timeout.
    assert!(sim.now.micros() < 1_000_000);
}

#[test]
fn tail_loss_waits_for_the_timer() {
    let mut sim = Sim::pair();
    let (c, s) = connect(&mut sim);
    sim.drop = Some(drop_data_from_a(2, 1));
    let start = sim.now;
    let data = pattern(3 * 1460);
    let got = transfer(&mut sim, Side::A, c, s, &data, 5 * SEC);
    assert!(got == data);
    let st = sim.a.stats();
    assert_eq!((st.tcp_fast_retransmits, st.tcp_timeouts), (0, 1));
    // No later segment, so no duplicate ACKs: the RTO (1 s) fires.
    let t = sim.now - start;
    assert!(t >= SEC && t < SEC + Duration::from_millis(5), "{t:?}");
}

#[test]
fn timeouts_back_off_and_karn_skips_samples() {
    let mut sim = Sim::pair();
    let (c, s) = connect(&mut sim);
    sim.drop = Some(drop_data_from_a(0, 3));
    let data = pattern(100);
    let t0 = sim.now;
    let got = transfer(&mut sim, Side::A, c, s, &data, 30 * SEC);
    assert_eq!(got, data);
    let times: Vec<u64> = sim
        .capture
        .iter()
        .filter(|x| {
            x.from == Side::A && tcp_of(&x.frame).is_some_and(|t| t.1 > 0)
        })
        .map(|x| (x.at - t0).as_millis() as u64)
        .collect();
    // Sent at 0, then again after 1, 2 and 4 seconds (5.5: doubling).
    assert_eq!(times, [0, 1000, 3000, 7000]);
    let i = sim.a.tcp_info(c).unwrap();
    // The ACK covered a segment sent four times: no sample (Karn), so the
    // backoff stays until new data gives a clean one.
    assert_eq!((i.backoff, i.rto), (3, 8 * SEC));
    assert_eq!(i.counters.timeouts, 3);
    transfer(&mut sim, Side::A, c, s, b"more", SEC);
    sim.run_for(SEC);
    let i = sim.a.tcp_info(c).unwrap();
    assert_eq!((i.backoff, i.rto), (0, SEC));
}

#[test]
fn random_loss_both_ways() {
    let mut sim = Sim::pair();
    let (c, s) = connect(&mut sim);
    let mut rng = rnet::rng::Rng::new(42);
    sim.drop = Some(Box::new(move |_| rng.next_u64() % 100 < 5));
    let data = pattern(200_000);
    let got = transfer(&mut sim, Side::A, c, s, &data, 600 * SEC);
    assert!(got == data, "{} of {}", got.len(), data.len());
    let back = transfer(&mut sim, Side::B, s, c, &data, 600 * SEC);
    assert!(back == data, "{} of {}", back.len(), data.len());
    assert!(sim.a.stats().tcp_retransmits > 0);
    assert!(sim.b.stats().tcp_retransmits > 0);
}

#[test]
fn zero_window_then_window_update() {
    let small = |b: &mut Config| {
        ch08(b);
        b.tcp.recv_buf = 4096;
    };
    let mut sim = sim_with(ch08, small);
    let (c, s) = connect(&mut sim);
    let data = pattern(20_000);
    let mut sent = 0;
    sim.run_until(SEC, |sim| {
        if let Ok(n) = sim.a.tcp_send(c, &data[sent..]) {
            sent += n;
        }
        false
    });
    // B read nothing: exactly its 4096 bytes went out, and B now offers
    // a zero window.
    let i = sim.a.tcp_info(c).unwrap();
    assert_eq!((i.snd_wnd, i.unacked), (0, 0));
    assert_eq!(sim.b.tcp_info(s).unwrap().unread, 4096);
    let l = tcp_lines(&sim);
    assert!(l.last().unwrap().contains("win 0"), "{l:#?}");
    // Reading sends a window update and the transfer resumes.
    let got = transfer(&mut sim, Side::A, c, s, &data[sent..], 5 * SEC);
    assert_eq!(got.len(), 20_000);
    assert!(got == data);
}

#[test]
fn icmp_port_unreachable_aborts_connect() {
    // A host that answers TCP with ICMP instead of RST (a firewall's
    // "reject with icmp-port-unreachable"): build that answer by hand.
    let mut b = Stack::new(Config::default());
    let mut q = FrameQueue::new(16, 1514);
    let t = Instant::ZERO;
    let c = b.tcp_connect(40003, SocketAddrV4::new(A, 80)).unwrap();
    b.poll(t, &mut q);
    // The SYN waits for ARP: answer it, and the SYN comes out.
    let mut arp = vec![0u8; 42];
    let a_mac = MacAddr([2, 0, 0, 0, 0, 1]);
    eth::write_header(&mut arp, MacAddr([2, 0, 0, 0, 0, 2]), a_mac, 0x0806);
    rnet::arp::ArpPacket {
        op: rnet::arp::OP_REPLY,
        sender_mac: a_mac,
        sender_ip: A,
        target_mac: MacAddr([2, 0, 0, 0, 0, 2]),
        target_ip: B,
    }
    .write(&mut arp[14..]);
    q.clear();
    b.receive(t, &arp, &mut q);
    let syn = q.pop_vec().unwrap();
    let ip = &syn[14..];
    let mut icmp = vec![0u8; 8 + ip.len()];
    rnet::icmp::write_error(&mut icmp, 3, 3, 0, ip);
    let mut h = Ipv4Header::new(A, B, ipv4::PROTO_ICMP, 64, icmp.len());
    h.id = 9;
    let mut f = vec![0u8; 14 + 20 + icmp.len()];
    eth::write_header(&mut f, MacAddr([2, 0, 0, 0, 0, 2]), a_mac, 0x0800);
    h.write(&mut f[14..]);
    f[34..].copy_from_slice(&icmp);
    b.receive(t, &f, &mut q);
    let mut buf = [0u8; 4];
    assert_eq!(
        b.tcp_recv(c, &mut buf),
        Err(Error::Unreachable { from: A, code: 3 })
    );
    assert_eq!(b.stats().tcp_icmp_errors, 1);
}

#[test]
fn hostile_segments_never_panic() {
    let mut sim = Sim::pair();
    connect(&mut sim);
    let mut rng = rnet::rng::Rng::new(5);
    let mut q = FrameQueue::new(64, 1514);
    let now = sim.now;
    let b_mac = MacAddr([2, 0, 0, 0, 0, 2]);
    let a_mac = MacAddr([2, 0, 0, 0, 0, 1]);
    for n in 0..5000 {
        let mut h = Header {
            src_port: [40000, 40001, rng.next_u16()][n % 3],
            dst_port: [7, 9, rng.next_u16()][n % 3],
            seq: Seq(rng.next_u64() as u32),
            ack: Seq(rng.next_u64() as u32),
            flags: rng.next_u64() as u8,
            window: rng.next_u16(),
            ..Header::default()
        };
        if n % 4 == 0 {
            h.options.mss = Some(rng.next_u16());
        }
        let len = (rng.next_u64() % 64) as usize;
        let data: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        let tl = segment::segment_len(&h.options, len);
        let mut ip = Ipv4Header::new(A, B, ipv4::PROTO_TCP, 64, tl);
        ip.id = n as u16;
        let mut f = vec![0u8; 14 + 20 + tl];
        eth::write_header(&mut f, b_mac, a_mac, 0x0800);
        ip.write(&mut f[14..]);
        segment::write(&mut f[34..], &h, A, B, &data);
        sim.b.receive(now, &f, &mut q);
        sim.b.poll(now, &mut q);
        q.clear();
    }
    assert!(sim.b.stats().tcp_rx >= 5000);
}

#[test]
fn no_second_copy_while_arp_is_pending() {
    // A's first ARP request is lost, so its SYN waits a second for the
    // retry, just as long as the first RTO. The timer must not queue a
    // second SYN behind the first (chapter 6's duplicate SYN).
    let mut sim = Sim::pair();
    let mut first = true;
    sim.drop = Some(Box::new(move |c: &Captured| {
        let arp = tcp_of(&c.frame).is_none() && c.from == Side::A;
        let drop = first && arp;
        first &= !arp;
        drop
    }));
    sim.b.tcp_listen(7, 8).unwrap();
    let c = sim.a.tcp_connect(40004, SocketAddrV4::new(B, 7)).unwrap();
    sim.run_for(3 * SEC);
    assert_eq!(sim.a.tcp_state(c), Ok(State::Established));
    let syns = sim
        .capture
        .iter()
        .filter(|x| tcp_of(&x.frame).is_some_and(|(h, _)| h.flags == SYN))
        .count();
    assert_eq!(syns, 1, "{}", sim.dump());
    assert_eq!(sim.a.stats().tcp_retransmits, 0);
    // The SYN spent a second in the ARP queue: no RTT sample from it.
    let i = sim.a.tcp_info(c).unwrap();
    assert_eq!((i.srtt, i.rto), (None, SEC));
}

#[test]
fn loss_and_reordering_never_corrupt_the_stream() {
    // Twelve seeds of 5% loss and up to 3 ms of jitter each way (so
    // segments overtake each other), an echo of 100 KB: every byte must
    // come back, in order.
    for seed in 1..=12u64 {
        let mut sim = Sim::pair();
        let (c, s) = connect(&mut sim);
        let mut rng = rnet::rng::Rng::new(seed);
        sim.drop = Some(Box::new(move |_| rng.next_u64() % 100 < 5));
        let mut rng2 = rnet::rng::Rng::new(seed + 100);
        sim.jitter = Some(Box::new(move |_| {
            Duration::from_micros(rng2.next_u64() % 3000)
        }));
        let data: Vec<u8> = (0..100_000u32)
            .map(|i| (i.wrapping_mul(seed as u32 + 7) >> 3) as u8)
            .collect();
        let mut sent = 0;
        let mut back = Vec::new();
        let mut buf = vec![0u8; 8192];
        sim.run_until(600 * SEC, |sim| {
            if sent < data.len()
                && let Ok(n) = sim.a.tcp_send(c, &data[sent..])
            {
                sent += n;
            }
            while let Ok(n) = sim.b.tcp_recv(s, &mut buf) {
                if n == 0 {
                    break;
                }
                let _ = sim.b.tcp_send(s, &buf[..n]);
            }
            while let Ok(n) = sim.a.tcp_recv(c, &mut buf) {
                if n == 0 {
                    break;
                }
                back.extend_from_slice(&buf[..n]);
            }
            back.len() == data.len()
        });
        assert!(
            back == data,
            "seed {seed}: {} of {}",
            back.len(),
            data.len()
        );
        assert!(sim.a.stats().tcp_retransmits > 0, "seed {seed}");
    }
}

#[test]
fn data_before_accept_is_kept() {
    // The client's first bytes can arrive with the handshake's last ACK,
    // before the server has called accept (the kernel's nc did that to
    // recho in chapter 6). They must wait in the new connection.
    let mut sim = Sim::pair();
    let l = sim.b.tcp_listen(7, 8).unwrap();
    let c = sim.a.tcp_connect(40005, SocketAddrV4::new(B, 7)).unwrap();
    sim.a.tcp_send(c, b"early").unwrap();
    sim.run_for(SEC);
    let s = sim.b.tcp_accept(l).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(sim.b.tcp_recv(s, &mut buf), Ok(5));
    assert_eq!(&buf[..5], b"early");
}
