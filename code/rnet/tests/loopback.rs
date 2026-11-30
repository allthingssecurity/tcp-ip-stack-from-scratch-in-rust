//! Part I's behaviour, end to end: two rnet stacks on a simulated wire in
//! virtual time (rnet::sim). A plays the kernel's side of tap0
//! (10.0.0.1), B is rnet (10.0.0.2).

use rnet::eth::{self, MacAddr};
use rnet::icmp;
use rnet::ipv4::{self, Ipv4Header};
use rnet::sim::{Captured, Side, Sim};
use rnet::time::Duration;
use rnet::{Error, FrameQueue, IcmpEvent, Ipv4Addr, SocketAddrV4, Stack};

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const A_MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
const SEC: Duration = Duration::from_secs(1);

/// The capture without timestamps, for comparing whole exchanges.
fn lines(sim: &Sim) -> Vec<String> {
    sim.dump()
        .lines()
        .map(|l| l.split_once(' ').map_or(l, |x| x.1).to_string())
        .collect()
}

fn ping_once(
    sim: &mut Sim,
    from: Side,
    to: Ipv4Addr,
    size: usize,
) -> IcmpEvent {
    let s = sim.stack(from);
    let h = s.icmp_open().unwrap();
    let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
    s.icmp_send_echo(h, to, 1, None, &data).unwrap();
    let mut got = None;
    sim.run_until(10 * SEC, |sim| {
        got = sim.stack(from).icmp_recv(h).ok();
        got.is_some()
    });
    got.expect("no answer")
}

#[test]
fn ping_resolves_then_replies() {
    let mut sim = Sim::pair();
    match ping_once(&mut sim, Side::A, B, 56) {
        IcmpEvent::EchoReply {
            from,
            seq,
            ttl,
            data,
        } => {
            assert_eq!((from, seq, ttl, data.len()), (B, 1, 64, 56));
            assert!(data.iter().enumerate().all(|(i, &b)| b == i as u8));
        }
        e => panic!("{e:?}"),
    }
    let l = lines(&sim);
    assert_eq!(l.len(), 4, "{l:#?}");
    assert_eq!(
        l[0],
        "A>B ARP, Request who-has 10.0.0.2 tell 10.0.0.1, length 46"
    );
    assert_eq!(
        l[1],
        "B>A ARP, Reply 10.0.0.2 is-at 02:00:00:00:00:02, length 46"
    );
    assert!(l[2].contains("ICMP echo request") && l[2].ends_with("length 64"));
    assert!(l[3].starts_with("B>A IP 10.0.0.2 > 10.0.0.1: ICMP echo reply"));
    // B learned A from A's request: no ARP of its own before replying.
    assert_eq!(sim.b.stats().arp_requests_tx, 0);
    assert_eq!(sim.b.stats().icmp_echo_replies_tx, 1);
}

#[test]
fn udp_echo_and_port_unreachable() {
    let mut sim = Sim::pair();
    let server = sim.b.udp_bind(7).unwrap();
    let client = sim.a.udp_bind(0).unwrap();
    let port = sim.a.udp_local_port(client).unwrap();
    assert!((49152..=65535).contains(&port));
    let to = SocketAddrV4::new(B, 7);
    sim.a.udp_send_to(client, to, b"hello").unwrap();
    let mut buf = [0u8; 2048];
    let mut answer = None;
    sim.run_until(5 * SEC, |sim| {
        // The echo server's whole job, between two steps of the wire.
        if let Ok((n, from)) = sim.b.udp_recv_from(server, &mut buf) {
            let data = buf[..n].to_vec();
            sim.b.udp_send_to(server, from, &data).unwrap();
        }
        let mut b2 = [0u8; 64];
        if let Ok((n, from)) = sim.a.udp_recv_from(client, &mut b2) {
            answer = Some((b2[..n].to_vec(), from));
        }
        answer.is_some()
    });
    assert_eq!(answer, Some((b"hello".to_vec(), to)));

    // A closed port answers with ICMP, and the error reaches the socket.
    sim.a
        .udp_send_to(client, SocketAddrV4::new(B, 9999), b"x")
        .unwrap();
    sim.run_for(SEC);
    let err = sim.a.udp_recv_from(client, &mut buf).unwrap_err();
    assert_eq!(err, Error::Unreachable { from: B, code: 3 });
    assert_eq!(
        sim.a.udp_recv_from(client, &mut buf),
        Err(Error::WouldBlock)
    );
    let last = lines(&sim).pop().unwrap();
    assert_eq!(
        last,
        "B>A IP 10.0.0.2 > 10.0.0.1: ICMP 10.0.0.2 udp port 9999 unreachable, \
         length 37"
    );
    assert_eq!(sim.b.udp_bind(7), Err(Error::AddrInUse));
    sim.b.udp_close(server).unwrap();
    assert_eq!(sim.b.udp_close(server), Err(Error::BadHandle));
}

#[test]
fn big_ping_is_fragmented_both_ways() {
    let mut sim = Sim::pair();
    match ping_once(&mut sim, Side::A, B, 3000) {
        IcmpEvent::EchoReply { data, .. } => {
            assert_eq!(data.len(), 3000);
            assert!(data.iter().enumerate().all(|(i, &b)| b == i as u8));
        }
        e => panic!("{e:?}"),
    }
    let l = lines(&sim);
    // ARP, ARP, then 3 fragments each way: 1480 + 1480 + 48 bytes of the
    // 3008-byte ICMP message.
    assert_eq!(l.len(), 8, "{l:#?}");
    assert!(l[2].contains("ICMP echo request") && l[2].contains("length 1480"));
    assert!(l[3].ends_with("ip-proto-1") && l[4].ends_with("ip-proto-1"));
    assert!(l[5].contains("ICMP echo reply"));
    assert_eq!(sim.b.stats().frag_reassembled, 1);
    assert_eq!(sim.b.stats().frag_tx, 3);
    assert_eq!(sim.a.stats().frag_reassembled, 1);
}

#[test]
fn arp_gives_up_after_three_requests() {
    let mut sim = Sim::pair();
    let h = sim.b.icmp_open().unwrap();
    let nobody = Ipv4Addr::new(10, 0, 0, 77);
    sim.b.icmp_send_echo(h, nobody, 1, None, &[0; 8]).unwrap();
    sim.run_for(10 * SEC);
    let reqs: Vec<_> = sim
        .capture
        .iter()
        .filter(|c| c.from == Side::B)
        .map(|c| c.at.micros())
        .collect();
    assert_eq!(reqs, [0, 1_000_000, 2_000_000], "one per second");
    assert_eq!(sim.b.stats().arp_unresolved_drops, 1);
    assert!(sim.b.poll_at().is_none(), "nothing left to do");
}

#[test]
fn off_link_goes_to_the_gateway() {
    let mut sim = Sim::pair();
    let h = sim.b.udp_bind(0).unwrap();
    let dns = SocketAddrV4::new(Ipv4Addr::new(169, 254, 169, 254), 53);
    sim.b.udp_send_to(h, dns, b"q").unwrap();
    sim.run_for(SEC / 2);
    let l = lines(&sim);
    // B asks for the gateway's MAC, not 169.254.169.254's.
    assert_eq!(
        l[0],
        "B>A ARP, Request who-has 10.0.0.1 tell 10.0.0.2, length 46"
    );
    assert!(l[2].starts_with("B>A IP 10.0.0.2."), "{l:#?}");
    assert!(l[2].contains("> 169.254.169.254.53: UDP, length 1"));
    // A (no gateway, not a router) drops it: not for its address.
    assert_eq!(sim.a.stats().ip_not_for_us, 1);
    let mut no_gw = Stack::new(rnet::Config {
        gateway: None,
        ..rnet::Config::default()
    });
    let h = no_gw.udp_bind(0).unwrap();
    assert_eq!(no_gw.udp_send_to(h, dns, b"q"), Err(Error::NoRoute));
}

#[test]
fn lost_fragment_times_out_with_icmp() {
    let mut sim = Sim::pair();
    // Drop every fragment A sends after the first one.
    sim.drop = Some(Box::new(|c: &Captured| {
        c.from == Side::A && is_later_fragment(&c.frame)
    }));
    let h = sim.a.icmp_open().unwrap();
    sim.a.icmp_send_echo(h, B, 9, None, &[7; 2000]).unwrap();
    let mut ev = None;
    sim.run_until(60 * SEC, |sim| {
        ev = sim.a.icmp_recv(h).ok();
        ev.is_some()
    });
    match ev {
        Some(IcmpEvent::Error { from, seq, error }) => {
            assert_eq!((from, seq), (B, 9));
            assert_eq!(error, Error::TimeExceeded { from: B, code: 1 });
        }
        e => panic!("{e:?}"),
    }
    // Linux's ipfrag_time: 30 s after the first fragment arrived.
    assert!(sim.now.micros() >= 30_000_000 && sim.now.micros() < 31_000_000);
    assert_eq!(sim.b.stats().frag_timeouts, 1);
}

fn is_later_fragment(frame: &[u8]) -> bool {
    let Ok(f) = eth::Frame::parse(frame) else {
        return false;
    };
    match Ipv4Header::parse(f.payload) {
        Ok((h, _)) => h.frag_offset != 0,
        Err(_) => false,
    }
}

/// A frame from A to B carrying `ip` as built by hand.
fn frame_to_b(ip: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 14 + ip.len()];
    eth::write_header(
        &mut f,
        MacAddr([2, 0, 0, 0, 0, 2]),
        MacAddr([2, 0, 0, 0, 0, 1]),
        eth::ETHERTYPE_IPV4,
    );
    f[14..].copy_from_slice(ip);
    f
}

fn fragment(id: u16, off: usize, more: bool, data: &[u8]) -> Vec<u8> {
    let mut h = Ipv4Header::new(A, B, ipv4::PROTO_ICMP, 64, data.len());
    h.id = id;
    h.frag_offset = off;
    h.more_fragments = more;
    let mut p = vec![0u8; 20 + data.len()];
    h.write(&mut p);
    p[20..].copy_from_slice(data);
    frame_to_b(&p)
}

#[test]
fn hostile_input_is_counted_not_trusted() {
    let mut b = Stack::new(rnet::Config::default());
    let mut q = FrameQueue::new(16, 1514);
    let t = rnet::Instant::ZERO;
    // A's ARP request teaches B A's MAC, so B's answers go out at once.
    let mut arp = vec![0u8; 42];
    eth::write_header(&mut arp, MacAddr::BROADCAST, A_MAC, eth::ETHERTYPE_ARP);
    rnet::arp::ArpPacket {
        op: rnet::arp::OP_REQUEST,
        sender_mac: A_MAC,
        sender_ip: A,
        target_mac: MacAddr::ZERO,
        target_ip: B,
    }
    .write(&mut arp[14..]);
    b.receive(t, &arp, &mut q);
    assert_eq!(q.len(), 1, "the ARP reply");
    q.clear();
    // Overlapping fragments: the whole datagram goes.
    b.receive(t, &fragment(1, 0, true, &[0; 16]), &mut q);
    b.receive(t, &fragment(1, 8, false, &[0; 16]), &mut q);
    assert_eq!(b.stats().frag_dropped, 1);
    // A bad IP checksum.
    let mut f = fragment(2, 0, false, &[8, 0, 0, 0, 0, 0, 0, 0]);
    f[14 + 10] ^= 0xff;
    b.receive(t, &f, &mut q);
    assert_eq!(b.stats().ip_bad_header, 1);
    // A protocol we do not speak: protocol unreachable, quoting it.
    let mut h = Ipv4Header::new(A, B, 132, 64, 20); // SCTP
    h.id = 3;
    let mut p = vec![0u8; 40];
    h.write(&mut p);
    b.receive(t, &frame_to_b(&p), &mut q);
    assert_eq!(b.stats().ip_unknown_proto, 1);
    assert_eq!(q.len(), 1, "the ICMP error");
    let out = q.pop_vec().unwrap();
    let (ih, msg) = Ipv4Header::parse(&out[14..]).unwrap();
    assert_eq!((ih.src, ih.dst, ih.proto), (B, A, ipv4::PROTO_ICMP));
    assert_eq!(
        &msg[..2],
        &[icmp::DEST_UNREACHABLE, icmp::PROTOCOL_UNREACHABLE]
    );
    assert_eq!(&msg[8..], &p[..], "quotes the whole 40-byte packet");
    // Since Part II rnet speaks TCP: a segment of zeros fails its
    // checksum and is counted, with nothing sent back.
    let mut h = Ipv4Header::new(A, B, ipv4::PROTO_TCP, 64, 20);
    h.id = 4;
    h.write(&mut p);
    p[20..].fill(0);
    b.receive(t, &frame_to_b(&p), &mut q);
    assert_eq!((b.stats().tcp_bad, q.len()), (1, 0));
    // Truncated and random frames: no panic, nothing sent.
    let mut rng = rnet::rng::Rng::new(9);
    for n in 0..5000 {
        let mut f: Vec<u8> =
            (0..n % 200).map(|_| rng.next_u64() as u8).collect();
        if f.len() > 34 {
            f[..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
            f[12..14].copy_from_slice(&[0x08, [0x00, 0x06][n % 2]]);
            f[14] = 0x45;
        }
        b.receive(t, &f, &mut q);
        q.clear();
    }
}

#[test]
fn trace_matches_tcpdump_words() {
    let (a, mut bcfg) = rnet::sim::lab_configs();
    bcfg.trace = 1;
    let mut sim = Sim::new(a, bcfg);
    ping_once(&mut sim, Side::A, B, 56);
    let t: Vec<String> = sim
        .b
        .take_trace()
        .into_iter()
        .map(|l| format!("{} {}", l.dir, l.text))
        .collect();
    assert_eq!(
        t[0],
        "In  ARP, Request who-has 10.0.0.2 tell 10.0.0.1, length 46"
    );
    assert_eq!(
        t[1],
        "Out ARP, Reply 10.0.0.2 is-at 02:00:00:00:00:02, length 46"
    );
    assert_eq!(t.len(), 4);
}
