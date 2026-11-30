//! Chapter 11: congestion control, end to end in virtual time. A sends
//! bulk data to B over a wire with a few milliseconds of delay; the tests
//! watch A's congestion window through `tcp_info`, the way chapter 11's
//! runs on the lab VM watch it through rnc.

use rnet::config::Config;
use rnet::eth;
use rnet::ipv4::{self, Ipv4Header};
use rnet::sim::{Captured, Side, Sim, lab_configs};
use rnet::stats::Stats;
use rnet::tcp::segment::Header;
use rnet::tcp::{CcAlgo, Seq, State, TcpInfo};
use rnet::time::{Duration, Instant};
use rnet::{Ipv4Addr, SocketAddrV4, TcpHandle};
use std::collections::HashSet;

const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const SEC: Duration = Duration::from_secs(1);
const MS: Duration = Duration::from_millis(1);
const MSS: u32 = 1460;

fn tcp_of(frame: &[u8]) -> Option<(Header, usize)> {
    let f = eth::Frame::parse(frame).ok()?;
    let (ip, payload) = Ipv4Header::parse(f.payload).ok()?;
    if ip.proto != ipv4::PROTO_TCP {
        return None;
    }
    let (h, data) = Header::parse(payload).ok()?;
    Some((h, data.len()))
}

/// Two stacks with `algo` and `sack` set, no timestamps (so a segment
/// carries 1460 bytes and the arithmetic stays round), `delay` each way.
fn sim_cc(algo: CcAlgo, sack: bool, delay: Duration) -> Sim {
    let (mut a, mut b) = lab_configs();
    for c in [&mut a, &mut b] {
        c.tcp.cc = algo;
        c.tcp.sack = sack;
        c.tcp.timestamps = false;
        c.tcp.send_buf = 4 << 20;
        c.tcp.recv_buf = 4 << 20;
        c.tcp.rto_min = 200 * MS; // Linux's floor
    }
    let mut sim = Sim::new(a, b);
    sim.delay = delay;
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

/// A sends `n` bytes, B reads them as they come; `watch` sees A's
/// TcpInfo after every step. Returns when everything arrived.
fn send(
    sim: &mut Sim,
    (c, s): (TcpHandle, TcpHandle),
    n: usize,
    limit: Duration,
    mut watch: impl FnMut(Instant, &TcpInfo),
) -> Duration {
    let data: Vec<u8> = (0..n).map(|i| (i % 253) as u8).collect();
    let (start, mut sent, mut got) = (sim.now, 0, 0);
    let mut buf = vec![0u8; 65536];
    let ok = sim.run_until(limit, |sim| {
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
        watch(sim.now, &sim.a.tcp_info(c).unwrap());
        got == n
    });
    assert!(ok, "{got} of {n} bytes");
    sim.now - start
}

/// Drops the first transmission of A's data segments number `which`
/// (counting distinct segments from 0), like the nftables rule of
/// chapter 11's script.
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

#[test]
fn slow_start_doubles_the_window_every_round_trip() {
    let mut sim = sim_cc(CcAlgo::Reno, true, 5 * MS);
    let conn = connect(&mut sim);
    let t0 = sim.now;
    let mut seen = Vec::new();
    send(&mut sim, conn, 2_000_000, 10 * SEC, |t, i| {
        seen.push(((t - t0).as_millis() as u64, i.cwnd / MSS));
    });
    let at = |ms: u64| seen.iter().rev().find(|s| s.0 <= ms).unwrap().1;
    // RFC 6928's ten segments, then each round trip of ACKs (one per
    // two segments, from B's delayed ACKs) doubles them.
    assert_eq!(at(0), 10);
    assert_eq!(at(15), 20);
    assert_eq!(at(25), 40);
    assert_eq!(at(35), 80);
    let info = sim.a.tcp_info(conn.0).unwrap();
    assert_eq!(info.ssthresh, u32::MAX, "no loss, no threshold");
    assert_eq!(info.counters.retransmits, 0);
}

#[test]
fn reno_halves_on_loss_then_adds_a_segment_per_round_trip() {
    let mut sim = sim_cc(CcAlgo::Reno, true, 5 * MS);
    let conn = connect(&mut sim);
    sim.drop = Some(drop_first(&[100]));
    let t0 = sim.now;
    let mut seen: Vec<(u64, u32, u32, bool, u32)> = Vec::new();
    let mut flight = 0;
    send(&mut sim, conn, 3_000_000, 10 * SEC, |t, i| {
        let ms = (t - t0).as_millis() as u64;
        if i.counters.fast_retransmits == 0 {
            flight = i.unacked; // the last sample before the loss
        }
        let ss = i.ssthresh / MSS;
        seen.push((ms, i.cwnd / MSS, ss, i.in_recovery, i.unacked));
    });
    // The loss is found in slow start; ssthresh becomes half of what
    // was in flight (RFC 5681 equation 4), and so does the window. (In
    // the step that found it, ACKs before the duplicates had sent more:
    // compare with the flight when recovery began.)
    let first = seen.iter().position(|s| s.3).unwrap();
    let (ssthresh, at_loss) = (seen[first].2, seen[first].4 / MSS);
    assert!(at_loss >= flight / MSS, "{at_loss} {flight}");
    assert!(ssthresh * 2 <= at_loss + 1, "{ssthresh} of {at_loss}");
    assert!(ssthresh * 2 + 2 >= at_loss, "{ssthresh} of {at_loss}");
    assert_eq!(seen[first].1, ssthresh, "cwnd = ssthresh");
    // After recovery: one segment more per 10 ms round trip.
    let end = seen.iter().rposition(|s| s.3).unwrap() + 1;
    let (t1, w1) = (seen[end].0, seen[end].1);
    let w2 = seen.iter().find(|s| s.0 >= t1 + 100).unwrap().1;
    assert!((9..=11).contains(&(w2 - w1)), "{w1} -> {w2} in 100 ms");
    let st = sim.a.stats();
    assert_eq!((st.tcp_fast_retransmits, st.tcp_timeouts), (1, 0));
}

/// Two segments of one window lost, no SACK: what Reno and NewReno do.
fn two_losses(algo: CcAlgo) -> (Duration, Stats, TcpInfo) {
    let mut sim = sim_cc(algo, false, 5 * MS);
    let conn = connect(&mut sim);
    sim.drop = Some(drop_first(&[30, 34]));
    let t = send(&mut sim, conn, 200_000, 30 * SEC, |_, _| {});
    (t, sim.a.stats().clone(), sim.a.tcp_info(conn.0).unwrap())
}

#[test]
fn newreno_partial_ack_repairs_the_second_hole() {
    let (t, st, newreno) = two_losses(CcAlgo::NewReno);
    // One fast retransmit; its ACK is partial (it stops at the second
    // hole), and NewReno sends that segment at once (RFC 6582 3.2).
    assert_eq!((st.tcp_fast_retransmits, st.tcp_timeouts), (1, 0));
    assert_eq!(st.tcp_retransmits, 2);
    assert!(t < 200 * MS, "{t:?}");
    // Reno ends recovery at that partial ACK, waits for three more
    // duplicate ACKs and halves its window a second time for the same
    // congestion.
    let (_, st, reno) = two_losses(CcAlgo::Reno);
    assert_eq!((st.tcp_fast_retransmits, st.tcp_timeouts), (2, 0));
    assert_eq!(reno.counters.retransmits, 2);
    assert_eq!(newreno.counters.fast_retransmits, 1);
}

#[test]
fn a_timeout_restarts_from_one_segment() {
    // B's ACKs are lost for 250 ms in the middle of a transfer. With
    // Linux's 200 ms floor the timer fires twice: once in the blackout,
    // once after it.
    let run = |algo: CcAlgo| {
        let mut sim = sim_cc(algo, true, 5 * MS);
        // A 64 KiB window keeps the flight at 44 segments for both.
        sim.b = rnet::Stack::new(Config {
            tcp: rnet::config::TcpConfig {
                recv_buf: 65535,
                window_scale: None,
                ..sim.b.config().tcp.clone()
            },
            ..sim.b.config().clone()
        });
        let conn = connect(&mut sim);
        let t0 = sim.now;
        sim.drop = Some(Box::new(move |c: &Captured| {
            let since = c.at - t0;
            c.from == Side::B && since >= 50 * MS && since < 300 * MS
        }));
        send(&mut sim, conn, 2_000_000, 30 * SEC, |_, _| {});
        // Retransmissions per millisecond after the timer fired.
        let mut bursts: Vec<(u64, usize)> = Vec::new();
        let mut seen: HashSet<Seq> = HashSet::new();
        for c in &sim.capture {
            let Some((h, len)) = tcp_of(&c.frame) else {
                continue;
            };
            if c.from != Side::A || len == 0 || seen.insert(h.seq) {
                continue;
            }
            let ms = (c.at - t0).as_millis() as u64;
            match bursts.last_mut() {
                Some(b) if ms < b.0 + 3 => b.1 += 1,
                _ => bursts.push((ms, 1)),
            }
        }
        (bursts, sim.a.stats().tcp_timeouts)
    };
    let (none, timeouts) = run(CcAlgo::None);
    // Chapter 8's rnet: the whole flight again, at each timeout.
    assert_eq!(timeouts, 2, "{none:?}");
    assert!(none.len() == 2 && none[0].1 > 40, "{none:?}");
    // RFC 5681 3.1: the loss window is one segment. Only ACKs were
    // lost, so the ACK of that one segment covers the whole flight.
    let (cubic, timeouts) = run(CcAlgo::Cubic);
    assert_eq!(timeouts, 2);
    let sizes: Vec<usize> = cubic.iter().map(|b| b.1).collect();
    assert_eq!(sizes, [1, 1], "{cubic:?}");
}

#[test]
fn cubic_returns_to_its_old_maximum_along_the_curve() {
    // A 100 ms round trip: long enough that CUBIC is out of its
    // Reno-friendly region and the cubic function decides.
    let mut sim = sim_cc(CcAlgo::Cubic, true, 50 * MS);
    let conn = connect(&mut sim);
    sim.drop = Some(drop_first(&[150]));
    let t0 = sim.now;
    let mut seen: Vec<(f64, u32, u32, bool)> = Vec::new();
    send(&mut sim, conn, 40_000_000, 60 * SEC, |t, i| {
        let s = (t - t0).as_secs_f64();
        seen.push((s, i.cwnd / MSS, i.ssthresh / MSS, i.in_recovery));
    });
    let first = seen.iter().position(|s| s.3).unwrap();
    // RFC 9438 4.6: ssthresh and cwnd become 0.7 of what was in flight,
    // which here, ACK by ACK in slow start, is the window W_max.
    let ssthresh = f64::from(seen[first].2);
    assert_eq!(seen[first].1, seen[first].2, "cwnd = ssthresh");
    let w_max = ssthresh / 0.7;
    // Back at W_max about K = cbrt(W_max * 0.3 / 0.4) seconds after
    // the end of recovery, flat around it (concave before, convex
    // after).
    let end = seen.iter().rposition(|s| s.3).unwrap() + 1;
    let k = (w_max * 0.3 / 0.4).cbrt();
    let w = |dt: f64| {
        let at = seen[end].0 + dt;
        f64::from(seen.iter().find(|s| s.0 >= at).map_or(0, |s| s.1))
    };
    assert!((w(k) / w_max - 1.0).abs() < 0.08, "{} {w_max} K {k}", w(k));
    // Concave: half way to K it has made up most of the distance.
    let half = (w(k / 2.0) - ssthresh) / (w_max - ssthresh);
    assert!(half > 0.75, "{half}");
    // Convex beyond it: C * 5^3 = 50 segments more five seconds on.
    let late = w(k + 5.0) - w_max;
    assert!(late > 30.0 && late < 70.0, "convex beyond K: {late}");
}

#[test]
fn an_idle_sender_does_not_grow_its_window() {
    let mut sim = sim_cc(CcAlgo::Cubic, true, 5 * MS);
    let (c, s) = connect(&mut sim);
    let mut buf = vec![0u8; 4096];
    for _ in 0..40 {
        sim.a.tcp_send(c, &[7u8; 1000]).unwrap();
        sim.run_for(50 * MS);
        while sim.b.tcp_recv(s, &mut buf).is_ok_and(|n| n > 0) {}
    }
    // 40 writes of 1000 bytes, all acknowledged, none limited by the
    // window (RFC 7661): it stays at ten segments.
    let i = sim.a.tcp_info(c).unwrap();
    assert_eq!(i.counters.bytes_acked, 40_000 + 1);
    assert_eq!(i.cwnd, 10 * MSS);
}

#[test]
fn switches_parse() {
    let mut c = Config::default();
    assert_eq!(c.tcp.cc, CcAlgo::Cubic, "Linux's default");
    assert_eq!(c.tcp.init_cwnd, 10);
    c.tcp.apply("cc=newreno,init_cwnd=4").unwrap();
    assert_eq!((c.tcp.cc, c.tcp.init_cwnd), (CcAlgo::NewReno, 4));
    assert!(c.tcp.apply("cc=vegas").is_err());
}
