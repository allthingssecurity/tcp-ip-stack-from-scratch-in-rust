//! Chapter 12: SACK and timestamps, end to end in virtual time. A (the
//! kernel's place on tap0) sends to B; losses are scripted on the wire.

use rnet::config::Config;
use rnet::eth;
use rnet::ipv4::{self, Ipv4Header};
use rnet::sim::{Captured, Side, Sim, lab_configs};
use rnet::tcp::segment::{self, Header};
use rnet::tcp::{CcAlgo, Seq, State};
use rnet::time::Duration;
use rnet::{FrameQueue, Ipv4Addr, SocketAddrV4, TcpHandle};
use std::collections::HashSet;

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const SEC: Duration = Duration::from_secs(1);
const MS: Duration = Duration::from_millis(1);

fn tcp_of(frame: &[u8]) -> Option<(Header, usize)> {
    let f = eth::Frame::parse(frame).ok()?;
    let (ip, payload) = Ipv4Header::parse(f.payload).ok()?;
    if ip.proto != ipv4::PROTO_TCP {
        return None;
    }
    let (h, data) = Header::parse(payload).ok()?;
    Some((h, data.len()))
}

fn sim_with(f: impl Fn(&mut Config)) -> Sim {
    let (mut a, mut b) = lab_configs();
    f(&mut a);
    f(&mut b);
    let mut sim = Sim::new(a, b);
    sim.delay = 5 * MS;
    sim
}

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

/// A sends `n` bytes to B, which reads them; returns the time it took.
fn send(sim: &mut Sim, c: TcpHandle, s: TcpHandle, n: usize) -> Duration {
    let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
    let (start, mut sent, mut got) = (sim.now, 0, 0);
    let mut buf = vec![0u8; 65536];
    let ok = sim.run_until(120 * SEC, |sim| {
        if sent < n
            && let Ok(k) = sim.a.tcp_send(c, &data[sent..])
        {
            sent += k;
        }
        while let Ok(k) = sim.b.tcp_recv(s, &mut buf) {
            if k == 0 {
                break;
            }
            assert!(buf[..k] == data[got..got + k], "corrupt at {got}");
            got += k;
        }
        got == n
    });
    assert!(ok, "{got} of {n}");
    sim.now - start
}

/// Drops the first transmission of A's data segments number `which`.
fn drop_first(which: &[usize]) -> rnet::sim::DropFn {
    let which: HashSet<usize> = which.iter().copied().collect();
    let mut seen: HashSet<Seq> = HashSet::new();
    Box::new(move |c: &Captured| {
        let Some((h, len)) = tcp_of(&c.frame) else {
            return false;
        };
        if c.from != Side::A || len == 0 || !seen.insert(h.seq) {
            return false;
        }
        which.contains(&(seen.len() - 1))
    })
}

/// The SACK blocks of B's ACKs, relative to A's first data byte.
fn sack_blocks(sim: &Sim, base: Seq) -> Vec<Vec<(u32, u32)>> {
    sim.capture
        .iter()
        .filter(|c| c.from == Side::B)
        .filter_map(|c| tcp_of(&c.frame))
        .map(|(h, _)| {
            let o = h.options;
            o.sack_blocks()
                .iter()
                .map(|&(l, r)| (l - base, r - base))
                .collect()
        })
        .filter(|b: &Vec<(u32, u32)>| !b.is_empty())
        .collect()
}

#[test]
fn sack_and_timestamps_are_negotiated() {
    let mut sim = sim_with(|_| {});
    let (c, s) = connect(&mut sim);
    let syn = sim.capture.iter().find_map(|c| tcp_of(&c.frame)).unwrap().0;
    assert!(syn.options.sack_permitted);
    let (val, ecr) = syn.options.timestamps.unwrap();
    assert_eq!(ecr, 0, "no ACK, no echo (RFC 7323 3.2)");
    let (a, b) = (sim.a.tcp_info(c).unwrap(), sim.b.tcp_info(s).unwrap());
    assert!(a.sack && a.timestamps && b.sack && b.timestamps);
    // Twelve bytes of every segment go to the timestamp: 1448 of data,
    // the mss:1448 that ss shows for a Linux connection.
    assert_eq!((a.snd_mss, b.snd_mss), (1448, 1448));
    // Every later segment carries a timestamp, and B's echo A's.
    let last = sim.capture.iter().rev().filter(|c| c.from == Side::B);
    let (h, _) = last.filter_map(|c| tcp_of(&c.frame)).next().unwrap();
    let (_, ecr) = h.options.timestamps.unwrap();
    assert!(ecr.wrapping_sub(val) < 1000, "{ecr} echoes {val}");
    // One side without them: neither is used.
    let mut sim = Sim::new(lab_configs().0, {
        let mut b = lab_configs().1;
        b.tcp.sack = false;
        b.tcp.timestamps = false;
        b
    });
    let (c, _) = connect(&mut sim);
    let a = sim.a.tcp_info(c).unwrap();
    assert!(!a.sack && !a.timestamps);
    assert_eq!(a.snd_mss, 1460);
    let synack = sim.capture.iter().filter_map(|c| tcp_of(&c.frame)).nth(1);
    let o = synack.unwrap().0.options;
    assert!(!o.sack_permitted && o.timestamps.is_none());
}

#[test]
fn the_receiver_reports_the_newest_block_first() {
    let mut sim = sim_with(|c| c.tcp.timestamps = false);
    let (c, s) = connect(&mut sim);
    let base = sim.a.tcp_info(c).unwrap().snd_nxt;
    sim.drop = Some(drop_first(&[2, 5, 8]));
    send(&mut sim, c, s, 12 * 1460);
    let b = sack_blocks(&sim, base);
    let k = 1460;
    // Segments 3 and 4 arrive after the hole at 2: one block, growing.
    assert_eq!(b[0], [(3 * k, 4 * k)]);
    assert_eq!(b[1], [(3 * k, 5 * k)]);
    // Segment 6, beyond the second hole, is reported first (RFC 2018
    // 4), the older block after it.
    assert_eq!(b[2], [(6 * k, 7 * k), (3 * k, 5 * k)]);
    assert_eq!(b[4], [(9 * k, 10 * k), (6 * k, 8 * k), (3 * k, 5 * k)]);
    assert_eq!(sim.a.stats().tcp_sack_recoveries, 1);
    assert_eq!(sim.a.stats().tcp_timeouts, 0);
}

/// Four segments of one window lost (chapter 12's experiment, after the
/// kernel's ref-g run): segments 40, 42, 44 and 46 of 300 kB.
fn four_losses(sack: bool) -> (Vec<Duration>, rnet::stats::Stats) {
    let mut sim = sim_with(|c| {
        c.tcp.sack = sack;
        c.tcp.cc = CcAlgo::Cubic;
    });
    let (c, s) = connect(&mut sim);
    sim.drop = Some(drop_first(&[40, 42, 44, 46]));
    send(&mut sim, c, s, 300_000);
    // When each retransmission left.
    let mut seen = HashSet::new();
    let rtx = sim
        .capture
        .iter()
        .filter(|x| x.from == Side::A)
        .filter(|x| {
            tcp_of(&x.frame)
                .is_some_and(|(h, len)| len > 0 && !seen.insert(h.seq))
        })
        .map(|x| x.at - rnet::time::Instant::ZERO)
        .collect();
    (rtx, sim.a.stats().clone())
}

#[test]
fn sack_repairs_four_holes_in_one_round_trip() {
    let (rtx, st) = four_losses(true);
    // One recovery, four retransmissions in the same instant, no timeout.
    assert_eq!(st.tcp_fast_retransmits, 1);
    assert_eq!((st.tcp_retransmits, st.tcp_timeouts), (4, 0));
    assert_eq!(rtx.len(), 4);
    assert!(rtx[3] - rtx[0] < MS, "{rtx:?}");
    // Without SACK (NewReno): the same four retransmissions, one per
    // round trip, each after a partial ACK.
    let (rtx, st) = four_losses(false);
    assert_eq!((st.tcp_retransmits, st.tcp_timeouts), (4, 0));
    let gaps: Vec<Duration> = rtx.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, [10 * MS, 10 * MS, 10 * MS]);
}

#[test]
fn the_rescue_retransmission_saves_a_lost_tail() {
    // Segment 5 and the last segment are lost. After the hole at 5 is
    // repaired, nothing is left to SACK the tail: without RFC 6675's
    // rule 4 only the timer would find it.
    let n = 20 * 1448;
    let mut sim = sim_with(|_| {});
    let (c, s) = connect(&mut sim);
    sim.drop = Some(drop_first(&[5, 19]));
    let t = send(&mut sim, c, s, n);
    let st = sim.a.stats();
    assert_eq!(st.tcp_rescue_retransmits, 1);
    assert_eq!(st.tcp_timeouts, 0);
    assert!(t < 100 * MS, "{t:?}");
}

#[test]
fn timestamps_measure_rtt_through_retransmissions() {
    // Chapter 8's case: one segment sent four times. With timestamps the
    // ACK echoes the TSval of the copy that arrived, so it gives a
    // sample and the backoff ends at once.
    let mut sim = sim_with(|_| {});
    let (c, s) = connect(&mut sim);
    let before = sim.a.tcp_info(c).unwrap().srtt.unwrap();
    let mut left = 3;
    sim.drop = Some(Box::new(move |x: &Captured| {
        let data = tcp_of(&x.frame).is_some_and(|t| t.1 > 0);
        let drop = x.from == Side::A && data && left > 0;
        left -= usize::from(drop);
        drop
    }));
    send(&mut sim, c, s, 100);
    sim.run_for(SEC); // the ACK reaches A
    let i = sim.a.tcp_info(c).unwrap();
    assert_eq!(i.counters.timeouts, 3);
    assert_eq!((i.backoff, i.rto), (0, SEC));
    // The handshake's sample included the ARP round trip (about 20 ms);
    // the echo measured 10 ms, and SRTT moved an eighth of the way.
    let srtt = i.srtt.unwrap();
    assert!(before >= 19 * MS && srtt < before, "{before:?} {srtt:?}");
    // Without timestamps Karn's rule leaves the backoff in place.
    let mut sim = sim_with(|c| c.tcp.timestamps = false);
    let (c, s) = connect(&mut sim);
    let mut left = 3;
    sim.drop = Some(Box::new(move |x: &Captured| {
        let data = tcp_of(&x.frame).is_some_and(|t| t.1 > 0);
        let drop = x.from == Side::A && data && left > 0;
        left -= usize::from(drop);
        drop
    }));
    send(&mut sim, c, s, 100);
    sim.run_for(SEC);
    assert_eq!(sim.a.tcp_info(c).unwrap().backoff, 3);
}

/// Replays one of A's old data segments to B with a sequence number
/// that is in B's window again (as after a wrap): only its timestamp
/// gives it away. Returns B's PAWS counter, whether B took the data,
/// and what B sent back.
fn replay_old(timestamps: bool) -> (u64, bool, Option<Header>) {
    let mut sim = sim_with(|c| c.tcp.timestamps = timestamps);
    let (c, s) = connect(&mut sim);
    send(&mut sim, c, s, 1000);
    let old = sim
        .capture
        .iter()
        .rev()
        .find(|x| {
            x.from == Side::A && tcp_of(&x.frame).is_some_and(|t| t.1 > 0)
        })
        .unwrap()
        .frame
        .clone();
    // A second later more data moves TS.Recent on.
    sim.run_for(SEC);
    send(&mut sim, c, s, 1000);
    let rcv_nxt = sim.b.tcp_info(s).unwrap().rcv_nxt;
    let (h, len) = tcp_of(&old).unwrap();
    let h = Header { seq: rcv_nxt, ..h };
    let payload = old[14 + 20 + h.header_len..].to_vec();
    assert_eq!(payload.len(), len);
    let mut replay = old.clone();
    segment::write(&mut replay[34..], &h, A, B, &payload);
    let mut q = FrameQueue::new(16, 1514);
    let now = sim.now;
    sim.b.receive(now, &replay, &mut q);
    sim.b.poll(now, &mut q);
    let taken = sim.b.tcp_info(s).unwrap().rcv_nxt != rcv_nxt;
    let answer = q.pop_vec().and_then(|f| tcp_of(&f)).map(|t| t.0);
    (sim.b.stats().tcp_paws_rejected, taken, answer)
}

#[test]
fn paws_drops_an_old_duplicate() {
    let (rejected, taken, answer) = replay_old(true);
    assert_eq!((rejected, taken), (1, false));
    // RFC 7323 5.3 R1: it is answered with an ACK of what B has.
    let ack = answer.unwrap();
    assert!(ack.options.timestamps.is_some() && ack.flags == segment::ACK);
    // Without timestamps nothing tells the old segment from new data.
    let (rejected, taken, _) = replay_old(false);
    assert_eq!((rejected, taken), (0, true));
}

#[test]
fn sack_blocks_fit_beside_full_segments() {
    // Both sides send at once and A's segments to B are lost now and
    // then: B's data segments carry SACK blocks, so they carry less
    // data, and no frame may exceed the MTU.
    let mut sim = sim_with(|_| {});
    let (c, s) = connect(&mut sim);
    sim.drop = Some(drop_first(&[3, 9, 15, 30]));
    let data = vec![1u8; 200_000];
    let (mut sa, mut sb, mut ga, mut gb) = (0, 0, 0, 0);
    let mut buf = vec![0u8; 65536];
    sim.run_until(30 * SEC, |sim| {
        if let Ok(k) = sim.a.tcp_send(c, &data[sa..]) {
            sa += k;
        }
        if let Ok(k) = sim.b.tcp_send(s, &data[sb..]) {
            sb += k;
        }
        while let Ok(k) = sim.a.tcp_recv(c, &mut buf) {
            ga += k;
            if k == 0 {
                break;
            }
        }
        while let Ok(k) = sim.b.tcp_recv(s, &mut buf) {
            gb += k;
            if k == 0 {
                break;
            }
        }
        ga == data.len() && gb == data.len()
    });
    assert_eq!((ga, gb), (data.len(), data.len()));
    let mut with_blocks = 0;
    for x in &sim.capture {
        assert!(x.frame.len() <= 1514, "{} bytes", x.frame.len());
        if let Some((h, len)) = tcp_of(&x.frame)
            && len > 0
            && h.options.sack_len > 0
        {
            with_blocks += 1;
            let opt = 12 + 4 + 8 * usize::from(h.options.sack_len);
            assert!(len + opt <= 1460, "{len} + {opt}");
        }
    }
    assert!(with_blocks > 0);
}

#[test]
fn sack_cuts_the_time_of_random_loss() {
    // 1 MB through 3% random loss on A's data, ten seeds each, with
    // and without SACK: how much SACK buys in virtual time.
    let total = |sack: bool| {
        let mut sum = Duration::ZERO;
        let mut timeouts = 0;
        for seed in 1..=10 {
            let mut sim = sim_with(|c| c.tcp.sack = sack);
            let (c, s) = connect(&mut sim);
            let mut rng = rnet::rng::Rng::new(seed);
            sim.drop = Some(Box::new(move |x: &Captured| {
                x.from == Side::A && rng.next_u64() % 100 < 3
            }));
            sum += send(&mut sim, c, s, 1_000_000);
            timeouts += sim.a.stats().tcp_timeouts;
        }
        (sum, timeouts)
    };
    let (with, to_with) = total(true);
    let (without, to_without) = total(false);
    assert!(with < without, "{with:?} vs {without:?}");
    assert!(to_with <= to_without, "{to_with} vs {to_without}");
}

#[test]
fn a_lost_retransmission_is_found_without_the_timer() {
    // Segment 5 is lost, and so is its fast retransmission. RFC 6675
    // alone would wait for the timer; once B SACKs data sent after the
    // retransmission, rnet knows it was lost and sends it again.
    let mut sim = sim_with(|_| {});
    let (c, s) = connect(&mut sim);
    let mut target = None;
    let mut seen = 0;
    let mut dropped = 0;
    sim.drop = Some(Box::new(move |x: &Captured| {
        let Some((h, len)) = tcp_of(&x.frame) else {
            return false;
        };
        if x.from != Side::A || len == 0 {
            return false;
        }
        if target.is_none() {
            if seen == 5 {
                target = Some(h.seq);
            }
            seen += 1;
        }
        let drop = target == Some(h.seq) && dropped < 2;
        dropped += usize::from(drop);
        drop
    }));
    let t = send(&mut sim, c, s, 200 * 1448);
    let st = sim.a.stats();
    assert_eq!((st.tcp_retransmits, st.tcp_timeouts), (2, 0));
    let i = sim.a.tcp_info(c).unwrap();
    assert_eq!(i.counters.lost_retransmits, 1);
    assert!(t < 200 * MS, "{t:?}");
}

#[test]
fn no_retransmission_is_called_lost_when_none_was() {
    // Only first transmissions are lost (3%, five seeds): every
    // retransmission arrives, so none may be counted lost.
    for seed in 1..=5 {
        let mut sim = sim_with(|_| {});
        let (c, s) = connect(&mut sim);
        let mut rng = rnet::rng::Rng::new(seed);
        let mut seen: HashSet<Seq> = HashSet::new();
        sim.drop = Some(Box::new(move |x: &Captured| {
            let Some((h, len)) = tcp_of(&x.frame) else {
                return false;
            };
            let first = x.from == Side::A && len > 0 && seen.insert(h.seq);
            first && rng.next_u64() % 100 < 3
        }));
        send(&mut sim, c, s, 1_000_000);
        let i = sim.a.tcp_info(c).unwrap();
        assert_eq!(i.counters.lost_retransmits, 0, "seed {seed}");
        assert!(i.counters.retransmits > 0, "seed {seed}");
    }
}
