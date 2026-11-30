//! Chapter 10, closing, end to end in virtual time: FIN both ways,
//! half-close, TIME-WAIT, RST on close with unread data, TIME-WAIT
//! reuse for a new SYN, and port reuse. A (10.0.0.1) plays the kernel's
//! side, B is rnet.

use rnet::config::Config;
use rnet::eth;
use rnet::ipv4::{self, Ipv4Header};
use rnet::sim::{Captured, Side, Sim, lab_configs};
use rnet::tcp::State;
use rnet::tcp::segment::{ACK, FIN, Header, RST};
use rnet::time::{Duration, Instant};
use rnet::{Error, Ipv4Addr, SocketAddrV4, TcpHandle};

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

fn segments(sim: &Sim, from: Side) -> Vec<(Instant, Header, usize)> {
    sim.capture
        .iter()
        .filter(|c| c.from == from && !c.dropped)
        .filter_map(|c| tcp_of(&c.frame).map(|(h, n)| (c.at, h, n)))
        .collect()
}

/// tcpdump's flags of every TCP segment, "A>B [F.]" style.
fn flags(sim: &Sim) -> Vec<String> {
    sim.dump()
        .lines()
        .filter_map(|l| {
            let f = l.find("Flags [")?;
            let end = l[f..].find(']')? + f + 1;
            let dir = l.split_whitespace().nth(1)?;
            Some(format!("{dir} {}", &l[f + 6..end]))
        })
        .collect()
}

fn sim_with(a: impl FnOnce(&mut Config), b: impl FnOnce(&mut Config)) -> Sim {
    let (mut ca, mut cb) = lab_configs();
    a(&mut ca);
    b(&mut cb);
    Sim::new(ca, cb)
}

fn connect_from(sim: &mut Sim, port: u16) -> (TcpHandle, TcpHandle) {
    let l = match sim.b.tcp_listen(7, 8) {
        Ok(l) => l,
        Err(_) => panic!("listen"),
    };
    accept(sim, l, port)
}

fn accept(sim: &mut Sim, l: TcpHandle, port: u16) -> (TcpHandle, TcpHandle) {
    let c = sim.a.tcp_connect(port, SocketAddrV4::new(B, 7)).unwrap();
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

/// Every rnet socket on a side, the closed ones included, as states.
fn states(sim: &Sim, side: Side) -> Vec<State> {
    let s = match side {
        Side::A => &sim.a,
        Side::B => &sim.b,
    };
    s.tcp_sockets()
        .iter()
        .filter(|i| i.state != State::Listen)
        .map(|i| i.state)
        .collect()
}

#[test]
fn half_close_then_the_other_half() {
    // A sends 1000 bytes and its FIN; B keeps sending, then closes.
    let mut sim = Sim::pair();
    let (c, s) = connect_from(&mut sim, 40000);
    sim.a.tcp_send(c, &[b'c'; 1000]).unwrap();
    sim.a.tcp_shutdown(c).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.a.tcp_state(c), Ok(State::FinWait2));
    assert_eq!(sim.b.tcp_state(s), Ok(State::CloseWait));
    let mut buf = [0u8; 2048];
    assert_eq!(sim.b.tcp_recv(s, &mut buf), Ok(1000));
    assert_eq!(sim.b.tcp_recv(s, &mut buf), Ok(0), "EOF");
    // The half-closed side still receives.
    sim.b.tcp_send(s, &[b's'; 2000]).unwrap();
    sim.b.tcp_close(s).unwrap();
    sim.run_for(SEC);
    let mut got = 0;
    while let Ok(n) = sim.a.tcp_recv(c, &mut buf) {
        if n == 0 {
            break;
        }
        got += n;
    }
    assert_eq!(got, 2000);
    assert_eq!(sim.a.tcp_state(c), Ok(State::TimeWait));
    assert!(states(&sim, Side::B).is_empty(), "B's side is gone");
}

#[test]
fn close_with_unread_data_resets() {
    let mut sim = Sim::pair();
    let (c, s) = connect_from(&mut sim, 40000);
    sim.a.tcp_send(c, &[b'c'; 1000]).unwrap();
    sim.run_for(SEC);
    let i = sim.b.tcp_info(s).unwrap();
    assert_eq!(i.unread, 1000);
    sim.b.tcp_close(s).unwrap();
    sim.run_for(SEC);
    // RST and ACK, with SEQ = SND.NXT and ACK = RCV.NXT, as Linux's.
    let last = segments(&sim, Side::B).pop().unwrap().1;
    assert_eq!(last.flags, RST | ACK);
    assert_eq!((last.seq, last.ack), (i.snd_nxt, i.rcv_nxt));
    let mut buf = [0u8; 16];
    assert_eq!(sim.a.tcp_recv(c, &mut buf), Err(Error::ConnectionReset));
    assert_eq!(sim.b.stats().tcp_abort_on_close, 1);
    assert!(states(&sim, Side::B).is_empty());
}

#[test]
fn without_close_rst_a_fin_hides_the_loss() {
    let mut sim = sim_with(|_| {}, |b| b.tcp.close_rst = false);
    let (c, s) = connect_from(&mut sim, 40000);
    sim.a.tcp_send(c, &[b'c'; 1000]).unwrap();
    sim.run_for(SEC);
    sim.b.tcp_close(s).unwrap();
    sim.run_for(SEC);
    assert!(flags(&sim).contains(&"B>A [F.]".to_string()));
    let mut buf = [0u8; 16];
    assert_eq!(sim.a.tcp_recv(c, &mut buf), Ok(0), "a plain EOF");
}

#[test]
fn data_after_close_resets() {
    // B closes first and lets go; A keeps sending. B can never deliver
    // those bytes: RST (RFC 1122 4.2.2.13), and A learns of it.
    let mut sim = Sim::pair();
    let (c, s) = connect_from(&mut sim, 40000);
    sim.b.tcp_close(s).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.a.tcp_state(c), Ok(State::CloseWait));
    assert_eq!(states(&sim, Side::B), [State::FinWait2]);
    sim.a.tcp_send(c, b"too late").unwrap();
    sim.run_for(SEC);
    let mut buf = [0u8; 16];
    assert_eq!(sim.a.tcp_recv(c, &mut buf), Ok(0), "B's FIN first");
    assert_eq!(sim.a.tcp_send(c, b"x"), Err(Error::ConnectionReset));
    assert_eq!(sim.b.stats().tcp_abort_on_data, 1);
    assert!(states(&sim, Side::B).is_empty());
}

#[test]
fn time_wait_answers_a_retransmitted_fin() {
    // A closes first. B's FIN arrives, A's ACK of it is lost, B sends
    // its FIN again: A, in TIME-WAIT, ACKs it again and restarts its
    // 60 s. Without TIME-WAIT the FIN would have earned a RST.
    let mut sim = Sim::pair();
    let (c, s) = connect_from(&mut sim, 40000);
    sim.a.tcp_close(c).unwrap();
    sim.run_for(SEC);
    let mut first = true;
    sim.drop = Some(Box::new(move |x: &Captured| {
        let ack = x.from == Side::A
            && tcp_of(&x.frame).is_some_and(|(h, _)| h.flags == ACK);
        let hit = first && ack;
        first &= !ack;
        hit
    }));
    sim.b.tcp_close(s).unwrap();
    sim.run_for(30 * SEC);
    assert_eq!(states(&sim, Side::A), [State::TimeWait]);
    assert!(states(&sim, Side::B).is_empty(), "LAST-ACK ended");
    let fins = segments(&sim, Side::B)
        .iter()
        .filter(|x| x.1.has(FIN))
        .count();
    assert_eq!(fins, 2);
    // 60 s from the second FIN (one RTO after the first), not the first.
    sim.run_for(Duration::from_millis(30_500));
    assert_eq!(states(&sim, Side::A), [State::TimeWait]);
    sim.run_for(Duration::from_secs(2));
    assert!(states(&sim, Side::A).is_empty());
}

#[test]
fn simultaneous_close_passes_through_closing() {
    let mut sim = sim_with(|a| a.trace = 1, |_| {});
    sim.delay = 10 * MS;
    let (c, s) = connect_from(&mut sim, 40000);
    sim.a.tcp_shutdown(c).unwrap();
    sim.b.tcp_shutdown(s).unwrap();
    sim.run_for(SEC);
    assert_eq!(sim.a.tcp_state(c), Ok(State::TimeWait));
    assert_eq!(sim.b.tcp_state(s), Ok(State::TimeWait));
    let moves: Vec<String> = sim
        .a
        .take_trace()
        .into_iter()
        .filter(|l| l.dir == rnet::trace::Dir::Event)
        .map(|l| l.text.split(": ").nth(1).unwrap().to_string())
        .collect();
    assert_eq!(
        moves[2..],
        [
            "ESTABLISHED -> FIN-WAIT-1",
            "FIN-WAIT-1 -> CLOSING",
            "CLOSING -> TIME-WAIT"
        ]
    );
}

/// Closes a connection with B closing first, so B holds TIME-WAIT.
fn b_closes_first(sim: &mut Sim, c: TcpHandle, s: TcpHandle) {
    sim.a.tcp_send(c, b"request").unwrap();
    sim.run_for(MS);
    let mut buf = [0u8; 16];
    assert_eq!(sim.b.tcp_recv(s, &mut buf), Ok(7), "read: a FIN, not RST");
    sim.b.tcp_close(s).unwrap();
    sim.run_until(SEC, |sim| {
        if sim.a.tcp_state(c) == Ok(State::CloseWait) {
            let _ = sim.a.tcp_close(c);
        }
        false
    });
    assert_eq!(states(sim, Side::B), [State::TimeWait]);
}

#[test]
fn a_new_syn_takes_over_time_wait() {
    // RFC 6191: A's next SYN from the same port has a larger sequence
    // number (the ISN clock moved on), so B opens the new connection at
    // once, with ISS = old SND.NXT + 65537, as Linux does.
    let mut sim = Sim::pair();
    let l = sim.b.tcp_listen(7, 8).unwrap();
    let (c, s) = accept(&mut sim, l, 40000);
    let old = sim.b.tcp_info(s).unwrap();
    // The request is unread: make B read it so its close is a FIN.
    let mut buf = [0u8; 16];
    sim.a.tcp_send(c, b"x").unwrap();
    sim.run_for(MS);
    let _ = sim.b.tcp_recv(s, &mut buf);
    sim.b.tcp_close(s).unwrap();
    sim.run_until(SEC, |sim| {
        if sim.a.tcp_state(c) == Ok(State::CloseWait) {
            let _ = sim.a.tcp_close(c);
        }
        false
    });
    assert_eq!(states(&sim, Side::B), [State::TimeWait]);
    let t0 = sim.now;
    let (c2, s2) = accept(&mut sim, l, 40000);
    assert!(sim.now - t0 < MS, "{:?}", sim.now - t0);
    let new = sim.b.tcp_info(s2).unwrap();
    // B's FIN took one more sequence number after `old`.
    assert_eq!(new.iss, old.snd_nxt + 1 + 65535 + 2);
    assert_eq!(sim.b.stats().tcp_tw_reused, 1);
    assert_eq!(sim.a.tcp_state(c2), Ok(State::Established));
}

#[test]
fn without_reuse_the_syn_waits_for_a_retransmission() {
    // tw_reuse off: B answers the SYN with an ACK for the old
    // connection; A, in SYN-SENT, answers that with a RST, which ends
    // B's TIME-WAIT (RFC 1337's assassination); A's SYN, sent again one
    // RTO later, gets through.
    let mut sim = sim_with(|_| {}, |b| b.tcp.tw_reuse = false);
    let l = sim.b.tcp_listen(7, 8).unwrap();
    let (c, s) = accept(&mut sim, l, 40000);
    b_closes_first(&mut sim, c, s);
    let t0 = sim.now;
    accept(&mut sim, l, 40000);
    let t = sim.now - t0;
    assert!(t >= SEC && t < SEC + 10 * MS, "{t:?}");
    let mut f = flags(&sim);
    let f = f.split_off(f.len() - 6);
    assert_eq!(
        f,
        [
            "A>B [S]", "B>A [.]", "A>B [R]", "A>B [S]", "B>A [S.]", "A>B [.]"
        ]
    );
}

#[test]
fn rfc1337_keeps_time_wait() {
    let mut sim = sim_with(
        |_| {},
        |b| {
            b.tcp.tw_reuse = false;
            b.tcp.rfc1337 = true;
        },
    );
    let l = sim.b.tcp_listen(7, 8).unwrap();
    let (c, s) = accept(&mut sim, l, 40000);
    b_closes_first(&mut sim, c, s);
    // The same exchange as above, but B ignores the RST: A's SYNs keep
    // getting ACKs until A gives up or TIME-WAIT ends.
    let c2 = sim.a.tcp_connect(40000, SocketAddrV4::new(B, 7)).unwrap();
    sim.run_for(10 * SEC);
    assert_eq!(states(&sim, Side::B), [State::TimeWait]);
    assert_eq!(sim.a.tcp_state(c2), Ok(State::SynSent));
}

#[test]
fn abort_sends_rst() {
    let mut sim = Sim::pair();
    let (c, s) = connect_from(&mut sim, 40000);
    sim.a.tcp_send(c, &[b'c'; 1000]).unwrap();
    sim.run_for(SEC);
    let i = sim.a.tcp_info(c).unwrap();
    sim.a.tcp_abort(c).unwrap();
    sim.run_for(SEC);
    let last = segments(&sim, Side::A).pop().unwrap().1;
    assert_eq!(last.flags, RST | ACK);
    assert_eq!((last.seq, last.ack), (i.snd_nxt, i.rcv_nxt));
    let mut buf = [0u8; 16];
    // The 1000 bytes are still there to read, then the reset.
    assert_eq!(sim.b.tcp_recv(s, &mut buf), Ok(16));
    let mut n = 16;
    while let Ok(k) = sim.b.tcp_recv(s, &mut buf) {
        n += k;
    }
    assert_eq!(n, 1000);
    assert_eq!(sim.b.tcp_recv(s, &mut buf), Err(Error::ConnectionReset));
}

#[test]
fn ports_in_time_wait_are_not_reused() {
    // A closed first: its 4-tuple sits in TIME-WAIT. A connect from the
    // same port to the same peer is refused (Linux: EADDRNOTAVAIL
    // without timestamps); an ephemeral port skips it.
    let mut sim = sim_with(|a| a.tcp.ephemeral = (40000, 40001), |_| {});
    let (c, s) = connect_from(&mut sim, 40000);
    sim.a.tcp_close(c).unwrap();
    sim.run_for(MS);
    sim.b.tcp_close(s).unwrap();
    sim.run_for(SEC);
    assert_eq!(states(&sim, Side::A), [State::TimeWait]);
    let peer = SocketAddrV4::new(B, 7);
    assert_eq!(sim.a.tcp_connect(40000, peer), Err(Error::AddrInUse));
    let c2 = sim.a.tcp_connect(0, peer).unwrap();
    assert_eq!(sim.a.tcp_info(c2).unwrap().local.port(), 40001);
    // After 60 s the port is free again.
    sim.run_for(61 * SEC);
    let _ = sim.a.tcp_close(c2);
    sim.run_for(SEC);
    assert!(sim.a.tcp_connect(40000, peer).is_ok());
}
