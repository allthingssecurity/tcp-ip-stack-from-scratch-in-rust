//! Chapter 16: TIME-WAIT in a table of its own, and a poll that visits
//! only the sockets with something to do. A (10.0.0.1) plays the
//! client, B is the server, which closes first, as an HTTP server does
//! after a response with "Connection: close" (RFC 9112 9.6).

use rnet::config::Config;
use rnet::eth;
use rnet::ipv4::{self, Ipv4Header};
use rnet::sim::{Captured, Side, Sim, lab_configs};
use rnet::tcp::State;
use rnet::tcp::segment::{ACK, FIN, Header};
use rnet::time::Duration;
use rnet::{Ipv4Addr, SocketAddrV4, TcpHandle};

const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const SEC: Duration = Duration::from_secs(1);
const MS: Duration = Duration::from_millis(1);

fn tcp_of(frame: &[u8]) -> Option<Header> {
    let f = eth::Frame::parse(frame).ok()?;
    let (ip, payload) = Ipv4Header::parse(f.payload).ok()?;
    if ip.proto != ipv4::PROTO_TCP {
        return None;
    }
    Header::parse(payload).ok().map(|(h, _)| h)
}

fn sim_with(b: impl FnOnce(&mut Config)) -> Sim {
    let (ca, mut cb) = lab_configs();
    b(&mut cb);
    Sim::new(ca, cb)
}

/// One connection from A's `port`; B closes first, A closes when it
/// sees B's FIN. B ends in TIME-WAIT.
fn one_request(sim: &mut Sim, l: TcpHandle, port: u16) {
    let c = sim.a.tcp_connect(port, SocketAddrV4::new(B, 7)).unwrap();
    let mut s = None;
    let ok = sim.run_until(5 * SEC, |sim| {
        if s.is_none() {
            s = sim.b.tcp_accept(l).ok();
        }
        s.is_some()
    });
    assert!(ok, "accept from port {port}: {}", sim.dump());
    sim.b.tcp_close(s.unwrap()).unwrap();
    sim.run_until(SEC, |sim| {
        if sim.a.tcp_state(c) == Ok(State::CloseWait) {
            let _ = sim.a.tcp_close(c);
        }
        false
    });
}

fn time_waits(sim: &Sim) -> usize {
    let all = sim.b.tcp_sockets();
    all.iter().filter(|i| i.state == State::TimeWait).count()
}

#[test]
fn time_wait_does_not_fill_the_socket_table() {
    // Before chapter 16, TIME-WAIT took a slot of the socket table, and
    // a table of 4 refused the fourth connection for 60 s.
    let mut sim = sim_with(|b| b.tcp.max_sockets = 4);
    let l = sim.b.tcp_listen(7, 8).unwrap();
    for port in 40000..40050 {
        one_request(&mut sim, l, port);
    }
    assert_eq!(time_waits(&sim), 50);
    assert_eq!(sim.b.stats().tcp_passive_opens, 50);
    assert_eq!(sim.b.stats().tcp_listen_drops, 0);
    assert_eq!(sim.b.stats().tcp_tw_overflow, 0);
    // An idle stack sleeps until its first TIME-WAIT ends, about 60 s
    // after the first connection closed, and none of them is left after.
    let at = sim.b.poll_at().expect("a deadline");
    assert!(at > sim.now && at - sim.now < 60 * SEC, "{at:?}");
    sim.run_for(61 * SEC);
    assert_eq!(time_waits(&sim), 0);
    assert_eq!(sim.b.poll_at(), None);
}

#[test]
fn past_the_cap_a_connection_closes_without_time_wait() {
    // Linux: net.ipv4.tcp_max_tw_buckets, "time wait bucket table
    // overflow" (tcp_time_wait in net/ipv4/tcp_minisocks.c).
    let mut sim = sim_with(|b| b.tcp.max_time_wait = 3);
    let l = sim.b.tcp_listen(7, 8).unwrap();
    for port in 40000..40005 {
        one_request(&mut sim, l, port);
    }
    assert_eq!(time_waits(&sim), 3);
    assert_eq!(sim.b.stats().tcp_tw_overflow, 2);
}

#[test]
fn the_table_acks_a_retransmitted_fin_with_its_timestamp() {
    // B's last ACK is lost; A's FIN comes again one RTO later. B, now an
    // entry in the TIME-WAIT table, ACKs it with RCV.NXT and echoes the
    // timestamp of the copy (RFC 7323 4.3, as the full socket does).
    let mut sim = Sim::pair();
    let l = sim.b.tcp_listen(7, 8).unwrap();
    let c = sim.a.tcp_connect(40000, SocketAddrV4::new(B, 7)).unwrap();
    let mut s = None;
    sim.run_until(SEC, |sim| {
        s = s.or_else(|| sim.b.tcp_accept(l).ok());
        s.is_some()
    });
    sim.b.tcp_close(s.unwrap()).unwrap();
    sim.run_for(MS);
    let mut first = true;
    sim.drop = Some(Box::new(move |x: &Captured| {
        let ack = x.from == Side::B
            && tcp_of(&x.frame).is_some_and(|h| h.flags == ACK);
        let hit = first && ack;
        first &= !ack;
        hit
    }));
    sim.a.tcp_close(c).unwrap();
    sim.run_for(3 * SEC);
    assert_eq!(time_waits(&sim), 1);
    let from = |side| {
        let sent = sim.capture.iter().filter(move |x| x.from == side);
        sent.filter(|x| !x.dropped).filter_map(|x| tcp_of(&x.frame))
    };
    let fins: Vec<Header> = from(Side::A).filter(|h| h.has(FIN)).collect();
    assert_eq!(fins.len(), 2, "{}", sim.dump());
    let last = from(Side::B).next_back().unwrap();
    assert_eq!(last.flags, ACK);
    assert_eq!(last.ack, fins[1].seq + 1);
    let (tsval, _) = fins[1].options.timestamps.unwrap();
    assert_eq!(last.options.timestamps.map(|t| t.1), Some(tsval));
    assert!(sim.a.tcp_sockets().is_empty(), "A's LAST-ACK ended");
}
