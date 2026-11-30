//! Chapter 16: what the poll's bookkeeping costs per request. A plays
//! wrk, with one request at a time on each connection; B answers like
//! rhttpd, with chapter 13's switches (Nagle off, delayed ACK 40 ms).
//! `cargo test --release --test sched -- --nocapture` prints the counts
//! (code/ch16-rginx/sched-cost.sh also counts instructions), and the
//! test fails if the bookkeeping grows back.

use rnet::sim::{Sim, lab_configs};
use rnet::tcp::State;
use rnet::time::Duration;
use rnet::{Ipv4Addr, SocketAddrV4, TcpHandle};
use std::collections::HashMap;

const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
/// A request and an answer of the sizes wrk and rhttpd exchange in
/// chapters 13 to 15.
const REQ: usize = 74;
const ANSWER: usize = 131;
const REQUESTS: u64 = 20_000;

/// Bytes read so far on a connection, and (A's side) whether a request
/// is out.
#[derive(Default)]
struct Conn {
    got: usize,
    sent: bool,
}

/// Runs `n` requests over `conns` connections once they are all up;
/// returns B's counts per request: `tcp_schedule` calls, timer index
/// operations, ready set operations, and the frames on the wire; and
/// the requests in all, those before every connection was up included.
fn closed_loop(conns: u16, n: u64) -> ([f64; 4], u64) {
    let (mut ca, mut cb) = lab_configs();
    // Each side knows the other's MAC, so no SYN waits for ARP.
    let (a, b) = ((ca.ip, ca.mac), (cb.ip, cb.mac));
    ca.arp.static_entries.push(b);
    cb.arp.static_entries.push(a);
    for c in [&mut ca, &mut cb] {
        c.tcp.nagle = false;
        c.tcp.delayed_ack = Some(Duration::from_millis(40));
    }
    let mut sim = Sim::new(ca, cb);
    sim.a.watch_tcp_events();
    sim.b.watch_tcp_events();
    let l = sim.b.tcp_listen(80, 1024).unwrap();
    let mut clients: HashMap<TcpHandle, Conn> = (0..conns)
        .map(|i| {
            let to = SocketAddrV4::new(B, 80);
            (sim.a.tcp_connect(40000 + i, to).unwrap(), Conn::default())
        })
        .collect();
    let mut servers: HashMap<TcpHandle, Conn> = HashMap::new();
    let (mut done, mut start) = (0u64, None);
    let mut buf = [0u8; 4096];
    let mut events = Vec::new();
    let ok = sim.run_until(Duration::from_secs(600), |sim| {
        events.extend(sim.b.tcp_events());
        for h in events.drain(..) {
            if h == l {
                while let Ok(s) = sim.b.tcp_accept(l) {
                    servers.insert(s, Conn::default());
                }
                continue;
            }
            let Some(v) = servers.get_mut(&h) else {
                continue;
            };
            while let Ok(k) = sim.b.tcp_recv(h, &mut buf) {
                if k == 0 {
                    break;
                }
                v.got += k;
            }
            while v.got >= REQ {
                v.got -= REQ;
                assert_eq!(sim.b.tcp_send(h, &[b'a'; ANSWER]), Ok(ANSWER));
            }
        }
        events.extend(sim.a.tcp_events());
        for h in events.drain(..) {
            let Some(c) = clients.get_mut(&h) else {
                continue;
            };
            if sim.a.tcp_state(h) != Ok(State::Established) {
                continue;
            }
            while let Ok(k) = sim.a.tcp_recv(h, &mut buf) {
                if k == 0 {
                    break;
                }
                c.got += k;
            }
            if c.sent && c.got >= ANSWER {
                c.got -= ANSWER;
                c.sent = false;
                done += 1;
            }
            if !c.sent {
                assert_eq!(sim.a.tcp_send(h, &[b'q'; REQ]), Ok(REQ));
                c.sent = true;
            }
        }
        // Count from the moment every connection is up.
        if start.is_none() && servers.len() == usize::from(conns) {
            start = Some((done, sim.b.tcp_sched_ops(), sim.capture.len()));
        }
        start.is_some_and(|(d0, _, _)| done - d0 >= n)
    });
    assert!(ok, "{done} of {n} requests");
    let (d0, ops0, f0) = start.unwrap();
    let ops = sim.b.tcp_sched_ops();
    let per = |k: usize| (ops[k] - ops0[k]) as f64 / (done - d0) as f64;
    let frames = (sim.capture.len() - f0) as f64 / (done - d0) as f64;
    ([per(0), per(1), per(2), frames], done)
}

fn report(conns: u16) -> [f64; 4] {
    let (r, all) = closed_loop(conns, REQUESTS);
    let [calls, timers, ready, frames] = r;
    println!(
        "{conns} connections: per request, tcp_schedule calls {calls:.2}, \
         timer index operations {timers:.3}, ready set operations \
         {ready:.2}; frames {frames:.2}; requests in all {all}"
    );
    // A request makes its socket ready once, and moves no deadline
    // earlier: the RTO restarts later, the delayed ACK is not armed.
    // Before the index learned to wait, every request cost two index
    // operations and four on the ready set (warstories-ch16.md, story 6).
    assert!(timers < 0.01, "{timers} timer index operations per request");
    assert!(ready < 1.01, "{ready} ready set operations per request");
    r
}

#[test]
fn one_connection() {
    report(1);
}

#[test]
fn fifty_connections() {
    report(50);
}

#[test]
fn four_hundred_connections() {
    report(400);
}
