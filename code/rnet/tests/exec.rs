//! Chapter 13's executor in virtual time: async tasks on stack B
//! (10.0.0.2) against a peer, stack A (10.0.0.1), driven by a closure
//! with the non-blocking socket calls, as in tests/tcp.rs.

use rnet::config::Config;
use rnet::exec::{Executor, Net, SimDriver};
use rnet::sim::lab_configs;
use rnet::tcp::State;
use rnet::time::{Duration, Instant};
use rnet::{Error, Ipv4Addr, SocketAddrV4, Stack, TcpHandle};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const MS: Duration = Duration::from_millis(1);

fn exec_with(
    app: impl FnMut(&mut Stack, Instant) + 'static,
) -> Executor<SimDriver> {
    exec_peer(|_| {}, app)
}

/// Like `exec_with`, with the peer's configuration changed by `peer`.
fn exec_peer(
    peer: impl FnOnce(&mut Config),
    app: impl FnMut(&mut Stack, Instant) + 'static,
) -> Executor<SimDriver> {
    let (mut a, b) = lab_configs();
    peer(&mut a);
    Executor::new(SimDriver::new(a, Box::new(app)), Stack::new(b))
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31) ^ seed).collect()
}

/// A peer client: connects from `port` to B:7, sends `data` as the window
/// allows, reads everything that comes back, and closes its side once
/// `expect` bytes have arrived.
#[derive(Default)]
struct Client {
    port: u16,
    h: Option<TcpHandle>,
    data: Vec<u8>,
    sent: usize,
    expect: usize,
    got: Vec<u8>,
    shut: bool,
    eof: bool,
    error: Option<Error>,
}

impl Client {
    fn new(port: u16, data: Vec<u8>, expect: usize) -> Client {
        Client {
            port,
            data,
            expect,
            ..Client::default()
        }
    }

    fn step(&mut self, s: &mut Stack, buf: &mut [u8]) {
        let h = match self.h {
            Some(h) => h,
            None => {
                let h = s.tcp_connect(self.port, SocketAddrV4::new(B, 7));
                *self.h.insert(h.unwrap())
            }
        };
        if self.sent < self.data.len()
            && let Ok(n) = s.tcp_send(h, &self.data[self.sent..])
        {
            self.sent += n;
        }
        loop {
            match s.tcp_recv(h, buf) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(n) => self.got.extend_from_slice(&buf[..n]),
                Err(Error::WouldBlock) => break,
                Err(e) => {
                    self.error = Some(e);
                    break;
                }
            }
        }
        if !self.shut && self.got.len() >= self.expect {
            let _ = s.tcp_shutdown(h);
            self.shut = true;
        }
    }
}

/// Echoes one connection until the peer closes, then closes ours.
async fn echo(s: rnet::exec::TcpStream) -> Result<usize, Error> {
    let mut buf = vec![0u8; 4096];
    let mut total = 0;
    loop {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        s.write_all(&buf[..n]).await?;
        total += n;
    }
    s.close().await?;
    Ok(total)
}

#[test]
fn sleeps_wake_in_deadline_order() {
    let mut ex = exec_with(|_, _| {});
    let net = ex.net();
    let woke = Rc::new(RefCell::new(Vec::new()));
    for (name, ms) in [("a", 30), ("b", 10), ("c", 20)] {
        let (net, woke) = (net.clone(), woke.clone());
        ex.spawn(async move {
            net.sleep(ms * MS).await;
            woke.borrow_mut().push((name, net.now()));
        });
    }
    let end = ex
        .block_on(async {
            net.sleep(50 * MS).await;
            net.now()
        })
        .unwrap();
    let ms = Instant::from_millis;
    assert_eq!(
        *woke.borrow(),
        [("b", ms(10)), ("c", ms(20)), ("a", ms(30))]
    );
    assert_eq!(end, ms(50));
    // One sleep in poll(2) per deadline, no spinning in between.
    assert_eq!(ex.stats().waits, 4, "{}", ex.stats());
    assert_eq!(ex.stats().timer_wakes, 4);
    assert_eq!((ex.timers(), ex.tasks()), (0, 0));
}

#[test]
fn echo_200k_with_flow_control() {
    let data = pattern(200_000, 7);
    let client =
        Rc::new(RefCell::new(Client::new(40000, data.clone(), data.len())));
    let c = client.clone();
    let mut buf = vec![0u8; 65536];
    let mut ex = exec_with(move |s, _| c.borrow_mut().step(s, &mut buf));
    let net = ex.net();
    let n = ex
        .block_on(async {
            let l = net.listen(7, 8)?;
            let s = l.accept().await?;
            echo(s).await
        })
        .unwrap()
        .unwrap();
    assert_eq!(n, data.len());
    let c = client.borrow();
    assert!(c.got == data, "echo differs ({} bytes)", c.got.len());
    assert!(c.eof && c.error.is_none());
}

#[test]
fn a_task_per_connection() {
    const N: u16 = 20;
    let clients: Vec<_> = (0..N)
        .map(|i| {
            let msg = format!("client {i} says hello\n").into_bytes();
            let len = msg.len();
            Rc::new(RefCell::new(Client::new(40000 + i, msg, len)))
        })
        .collect();
    let cs = clients.clone();
    let mut buf = vec![0u8; 4096];
    let mut ex = exec_with(move |s, _| {
        for c in &cs {
            c.borrow_mut().step(s, &mut buf);
        }
    });
    let net = ex.net();
    let finished = Rc::new(Cell::new(0));
    let f = finished.clone();
    ex.block_on(async move {
        let l = net.listen(7, N.into()).unwrap();
        for _ in 0..N {
            let s = l.accept().await.unwrap();
            let f = f.clone();
            net.spawn(async move {
                echo(s).await.unwrap();
                f.set(f.get() + 1);
            });
        }
        while f.get() < N {
            net.sleep(MS).await;
        }
    })
    .unwrap();
    assert_eq!(finished.get(), N);
    assert_eq!(ex.stats().spawned, u64::from(N));
    for c in &clients {
        let c = c.borrow();
        assert_eq!(c.got, c.data);
        assert!(c.eof);
    }
}

#[test]
fn write_all_waits_for_a_slow_reader() {
    // The server sends 1 MiB; the peer offers a 16 KiB window and reads
    // 2000 bytes per step, so write_all has to wait for ACKs that open
    // the window again.
    let data = pattern(1 << 20, 3);
    let got = Rc::new(RefCell::new(Vec::new()));
    let peer = Rc::new(Cell::new(None));
    let (g, p) = (got.clone(), peer.clone());
    let mut ex = exec_peer(
        |c| c.tcp.recv_buf = 16384,
        move |s, _| {
            let h = match p.get() {
                Some(h) => h,
                None => {
                    let to = SocketAddrV4::new(B, 80);
                    let h = s.tcp_connect(40000, to).unwrap();
                    p.set(Some(h));
                    h
                }
            };
            let mut buf = [0u8; 2000];
            if let Ok(n) = s.tcp_recv(h, &mut buf) {
                g.borrow_mut().extend_from_slice(&buf[..n]);
            }
        },
    );
    let net = ex.net();
    let d = data.clone();
    ex.block_on(async move {
        let l = net.listen(80, 1).unwrap();
        let s = l.accept().await.unwrap();
        s.write_all(&d).await.unwrap();
        // Returns once the peer has acknowledged everything.
        s.close().await.unwrap();
    })
    .unwrap();
    // What the peer has received and not read yet fits in its window.
    let read = got.borrow().len();
    assert!(data.len() - read <= 16384, "{read} bytes read");
    let (peer_stack, h) = (&mut ex.driver().peer, peer.get().unwrap());
    let mut rest = vec![0u8; 16384];
    let n = peer_stack.tcp_recv(h, &mut rest).unwrap_or(0);
    got.borrow_mut().extend_from_slice(&rest[..n]);
    assert!(*got.borrow() == data, "{} bytes", got.borrow().len());
    let st = ex.stats();
    // Every poll but the first was asked for by a waker: the task waited
    // for ACKs instead of being polled in a loop.
    assert!(st.io_wakes > 0, "{st}");
    assert!(st.polls <= 1 + st.io_wakes + st.timer_wakes, "{st}");
}

#[test]
fn connect_refused_and_connect_accepted() {
    let accepted = Rc::new(Cell::new(false));
    let (acc, mut l) = (accepted.clone(), None);
    let mut ex = exec_with(move |s, _| {
        let l = *l.get_or_insert_with(|| s.tcp_listen(80, 4).unwrap());
        if let Ok(c) = s.tcp_accept(l) {
            acc.set(true);
            let _ = s.tcp_send(c, b"hi");
            let _ = s.tcp_shutdown(c);
        }
    });
    let net = ex.net();
    let (refused, greeting) = ex
        .block_on(async {
            let refused = net.connect(SocketAddrV4::new(A, 9)).await.err();
            let s = net.connect(SocketAddrV4::new(A, 80)).await?;
            let mut buf = [0u8; 16];
            let mut got = Vec::new();
            loop {
                let n = s.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.close().await?;
            Ok::<_, Error>((refused, got))
        })
        .unwrap()
        .unwrap();
    assert_eq!(refused, Some(Error::ConnectionRefused));
    assert_eq!(greeting, b"hi");
    assert!(accepted.get());
}

#[test]
fn timeout_gives_up_and_leaves_no_timer() {
    let (sent, mut h) = (Rc::new(Cell::new(false)), None);
    let s2 = sent.clone();
    let mut ex = exec_with(move |s, now| {
        let h = *h.get_or_insert_with(|| {
            s.tcp_connect(40000, SocketAddrV4::new(B, 80)).unwrap()
        });
        // Silent until the server's first timeout, then one request.
        if now >= Instant::from_millis(5000) && !s2.get() {
            s2.set(s.tcp_send(h, b"late").is_ok());
        }
    });
    let net = ex.net();
    let (first, at, second) = ex
        .block_on(async {
            let l = net.listen(80, 1).unwrap();
            let s = l.accept().await.unwrap();
            let start = net.now();
            let mut buf = [0u8; 8];
            let first = net.timeout(5000 * MS, s.read(&mut buf)).await;
            let at = net.now() - start;
            let n = net.timeout(5000 * MS, s.read(&mut buf)).await;
            (first, at, n.map(|r| r.map(|n| buf[..n].to_vec())))
        })
        .unwrap();
    assert_eq!(first, None);
    assert_eq!(at, 5000 * MS);
    assert_eq!(second, Some(Ok(b"late".to_vec())));
    assert_eq!(ex.timers(), 0, "the second timeout's timer is cancelled");
}

#[test]
fn dropping_a_stream_closes_it() {
    let state = Rc::new(RefCell::new((None, false)));
    let st = state.clone();
    let mut ex = exec_with(move |s, _| {
        let mut st = st.borrow_mut();
        let h = *st.0.get_or_insert_with(|| {
            s.tcp_connect(40000, SocketAddrV4::new(B, 80)).unwrap()
        });
        let mut buf = [0u8; 8];
        if s.tcp_recv(h, &mut buf) == Ok(0) {
            st.1 = true;
        }
    });
    let net = ex.net();
    let n = net.clone();
    ex.block_on(async move {
        let l = net.listen(80, 1).unwrap();
        drop(l.accept().await.unwrap());
        // Keep running until the peer has seen our FIN.
        net.sleep(10 * MS).await;
    })
    .unwrap();
    assert!(state.borrow().1, "the peer saw EOF");
    let h = state.borrow().0.unwrap();
    let peer_state = ex.driver().peer.tcp_state(h).unwrap();
    assert_eq!(peer_state, State::CloseWait);
    // The stack still has the closed socket until the peer closes.
    assert_eq!(n.with_stack(|s| s.tcp_sockets().len()), 1);
}

#[test]
fn an_idle_server_sleeps() {
    let mut ex = exec_with(|_, _| {});
    let net: Net = ex.net();
    let r = ex
        .block_on(async {
            let l = net.listen(80, 8).unwrap();
            net.timeout(10_000 * MS, l.accept())
                .await
                .map(|r| r.is_ok())
        })
        .unwrap();
    assert_eq!(r, None);
    let st = ex.stats();
    assert!(st.turns <= 3 && st.waits == 1, "{st}");
}
