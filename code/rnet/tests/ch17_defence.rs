//! Chapter 17: a listener under a SYN flood, in virtual time. A plays
//! both the attacker and the client. Its first connections never finish
//! their handshakes (the wire drops their ACKs, as a spoofed source
//! never answers), so they fill B's backlog with half-open connections;
//! then a real client connects, with SYN cookies off and on.

use rnet::config::Config;
use rnet::eth;
use rnet::ipv4::{self, Ipv4Header};
use rnet::sim::{Captured, Side, Sim, lab_configs};
use rnet::tcp::segment::{ACK, Header, SYN};
use rnet::tcp::{State, SynCookies, TcpSocket};
use rnet::time::Duration;
use rnet::{Ipv4Addr, SocketAddrV4, TcpHandle};

const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const SEC: Duration = Duration::from_secs(1);
const MS: Duration = Duration::from_millis(1);
const BACKLOG: usize = 4;
const CLIENT_PORT: u16 = 50000;

fn tcp_of(frame: &[u8]) -> Option<Header> {
    let f = eth::Frame::parse(frame).ok()?;
    let (ip, payload) = Ipv4Header::parse(f.payload).ok()?;
    if ip.proto != ipv4::PROTO_TCP {
        return None;
    }
    Header::parse(payload).ok().map(|(h, _)| h)
}

fn sim_with(f: impl Fn(&mut Config)) -> Sim {
    let (mut a, mut b) = lab_configs();
    f(&mut a);
    f(&mut b);
    let mut sim = Sim::new(a, b);
    sim.delay = 5 * MS;
    // Only the flood's SYNs arrive: what else its ports send is dropped,
    // as nothing comes back from a spoofed source.
    let flood = 40000..40000 + BACKLOG as u16;
    sim.drop = Some(Box::new(move |c: &Captured| {
        c.from == Side::A
            && tcp_of(&c.frame).is_some_and(|h| {
                flood.contains(&h.src_port) && h.flags & SYN == 0
            })
    }));
    sim
}

/// Fills B's backlog with half-open connections, then connects from
/// CLIENT_PORT and echoes one message. Returns how long the client took
/// to reach ESTABLISHED, and B's connection.
fn flood_then_connect(sim: &mut Sim) -> (Option<Duration>, TcpHandle) {
    let l = sim.b.tcp_listen(7, BACKLOG).unwrap();
    for i in 0..BACKLOG as u16 {
        sim.a
            .tcp_connect(40000 + i, SocketAddrV4::new(B, 7))
            .unwrap();
    }
    sim.run_for(100 * MS);
    let half_open = sim
        .b
        .tcp_sockets()
        .iter()
        .filter(|i| i.state == State::SynReceived)
        .count();
    assert_eq!(half_open, BACKLOG, "{}", sim.dump());
    let start = sim.now;
    let to = SocketAddrV4::new(B, 7);
    let c = sim.a.tcp_connect(CLIENT_PORT, to).unwrap();
    let mut took = None;
    sim.run_until(200 * SEC, |sim| {
        if took.is_none() && sim.a.tcp_state(c) == Ok(State::Established) {
            took = Some(sim.now - start);
        }
        took.is_some()
    });
    let mut s = None;
    sim.run_until(5 * SEC, |sim| {
        s = s.or_else(|| sim.b.tcp_accept(l).ok());
        s.is_some()
    });
    (took, s.expect("accepted"))
}

#[test]
fn without_cookies_the_client_waits_for_the_flood_to_time_out() {
    let mut sim = sim_with(|c| c.tcp.syn_cookies = SynCookies::Off);
    let (took, _) = flood_then_connect(&mut sim);
    // The half-open connections give up after 5 SYN-ACK retransmissions
    // (1 + 2 + 4 + 8 + 16 + 32 s); the client's SYNs, sent at 0, 1, 3,
    // 7, 15, 31 and 63 s, find room only with the last one.
    let took = took.expect("connected in the end");
    let st = sim.b.stats();
    println!(
        "cookies off: connected after {took:?}, {} SYNs dropped",
        st.tcp_listen_drops
    );
    assert!(took > 60 * SEC && took < 70 * SEC, "{took:?}");
    assert_eq!((st.tcp_syncookies_sent, st.tcp_listen_drops), (0, 6));
}

#[test]
fn with_cookies_the_client_connects_at_once() {
    let mut sim = sim_with(|_| {}); // the default: cookies on overflow
    let (took, s) = flood_then_connect(&mut sim);
    println!("cookies on: connected after {took:?}");
    assert_eq!(took, Some(10 * MS), "one round trip");
    let st = sim.b.stats().clone();
    assert_eq!((st.tcp_syncookies_sent, st.tcp_syncookies_recv), (1, 1));
    assert_eq!(st.tcp_listen_drops, 0);
    // The cookie kept the MSS (1460 is in the table) and the timestamp
    // the window scale and SACK permitted: the connection is whole.
    let i = sim.b.tcp_info(s).unwrap();
    assert_eq!(i.snd_mss, 1460 - 12);
    assert!(i.sack && i.timestamps);
    assert_eq!(i.wscale, Some((7, 7)));
    assert_eq!(i.remote.port(), CLIENT_PORT);
}

#[test]
fn without_timestamps_a_cookie_loses_window_scale_and_sack() {
    let mut sim = sim_with(|c| c.tcp.timestamps = false);
    let (took, s) = flood_then_connect(&mut sim);
    assert_eq!(took, Some(10 * MS));
    let i = sim.b.tcp_info(s).unwrap();
    assert!(!i.sack && !i.timestamps);
    assert_eq!(i.wscale, None);
    assert_eq!(i.snd_mss, 1460);
}

#[test]
fn a_forged_cookie_ack_is_reset() {
    let mut sim = sim_with(|c| c.tcp.syn_cookies = SynCookies::Always);
    let l = sim.b.tcp_listen(7, BACKLOG).unwrap();
    sim.a
        .tcp_connect(CLIENT_PORT, SocketAddrV4::new(B, 7))
        .unwrap();
    assert!(sim.run_until(SEC, |sim| sim.b.tcp_accept(l).is_ok()));
    assert_eq!(sim.b.stats().tcp_syncookies_recv, 1);
    // An ACK from a port that has not sent its SYN yet: no cookie in it.
    let before = sim.b.stats().tcp_rst_tx;
    let other = sim.a.tcp_connect(40100, SocketAddrV4::new(B, 7)).unwrap();
    sim.a
        .tcp_inject(
            other,
            rnet::tcp::Inject {
                seq: rnet::tcp::Seq(1),
                ack: rnet::tcp::Seq(12345),
                flags: ACK,
                window: 1000,
                data: Vec::new(),
            },
        )
        .unwrap();
    sim.run_for(50 * MS);
    let st = sim.b.stats();
    assert_eq!(st.tcp_syncookies_failed, 1);
    assert!(st.tcp_rst_tx > before);
}

/// What one half-open connection costs rnet: a whole `TcpSocket` until
/// its SYN-ACKs time out. (Linux: a request socket, "about 304 bytes"
/// in ip-sysctl.rst; with cookies, nothing.)
#[test]
fn half_open_cost() {
    let n = std::mem::size_of::<TcpSocket>();
    println!("size_of::<TcpSocket>() = {n} bytes");
    assert!(n < 4096);
}
