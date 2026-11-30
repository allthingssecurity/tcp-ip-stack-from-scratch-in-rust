//! The whole stack: rnet as `sim::lab_configs` sets up side B (10.0.0.2),
//! fed one frame per record, with the fuzzer playing every other host on
//! the link. Before the first frame the stack has a UDP echo socket on
//! port 7, a TCP listener on port 80, a TCP connection opening to
//! 10.0.0.1:5000 and a ping on its way, so that answers, replies and
//! errors all have somewhere to go.
//!
//! Control byte of a record: bit 0 set = leave the checksums as they are
//! (clear: fix them, see record.rs); bits 1-3 = how far the clock moves
//! before the frame; bit 4 = the application runs (accepts, echoes what it
//! reads); bit 5 = it closes its first connection; bit 6 = it sends 4000
//! bytes on each; bit 7 = it aborts its first connection.
//!
//! After every receive and poll, each frame rnet sent goes through
//! check.rs, the driver's loop is checked for spinning (poll_at says
//! "now" again and again), and the live heap is compared with what the
//! input could justify.

use crate::alloc;
use crate::check::{self, Ctx};
use crate::record::{fix_checksums, records};
use rnet::time::Duration;
use rnet::{Error, UdpHandle};
use rnet::{FrameQueue, Instant, Ipv4Addr, SocketAddrV4, Stack, TcpHandle};
use std::cell::RefCell;

const STEPS_MS: [u64; 8] = [0, 1, 10, 200, 1000, 3000, 31_000, 61_000];

/// Heap the stack may hold beyond its start for each byte it was given
/// (frames, data the application queued), and a fixed allowance.
const HEAP_PER_BYTE: usize = 4;
const HEAP_SLACK: usize = 256 * 1024;

thread_local! {
    // One transmit ring for every run: allocating 512 frame buffers per
    // input would cost more than most inputs.
    static QUEUE: RefCell<FrameQueue> =
        RefCell::new(FrameQueue::new(512, 1514));
}

pub fn config() -> rnet::Config {
    let (_, mut b) = rnet::sim::lab_configs();
    // A fixed ISN: an input that completes a handshake keeps working
    // when it is replayed, and the fuzzer can learn the number from
    // comparisons.
    b.tcp.isn = Some(1_000_000);
    b
}

pub struct StackRun {
    pub st: Stack,
    pub ctx: Ctx,
    pub now: Instant,
    listener: TcpHandle,
    udp: UdpHandle,
    conns: Vec<TcpHandle>,
    heap_base: usize,
    bytes_in: usize,
    /// Copies of the frames the last step sent (the generator learns
    /// sequence numbers and ARP requests from them).
    pub keep_out: bool,
    pub out: Vec<Vec<u8>>,
}

impl StackRun {
    pub fn new() -> StackRun {
        StackRun::with_out(false)
    }

    /// `keep_out`: keep copies of the frames each step sends in `out`.
    pub fn with_out(keep_out: bool) -> StackRun {
        let cfg = config();
        let ctx = Ctx::new(&cfg);
        // A panic in the last input may have left frames queued.
        QUEUE.with(|q| q.borrow_mut().clear());
        let mut st = Stack::new(cfg);
        let udp = st.udp_bind(7).expect("udp 7");
        let listener = st.tcp_listen(80, 4).expect("listen 80");
        let peer = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 5000);
        let c = st.tcp_connect(0, peer).expect("connect");
        let ping = st.icmp_open().expect("icmp");
        let _ = st.icmp_send_echo(ping, *peer.ip(), 1, None, b"rnet-fuzz");
        let mut r = StackRun {
            st,
            ctx,
            now: Instant::ZERO,
            listener,
            udp,
            conns: vec![c],
            heap_base: 0,
            bytes_in: 0,
            keep_out,
            out: Vec::new(),
        };
        r.poll();
        r.heap_base = alloc::live();
        r
    }

    fn drain(&mut self, to_broadcast: bool) -> usize {
        let ctx = self.ctx;
        let keep = self.keep_out;
        let out = &mut self.out;
        QUEUE.with(|q| {
            let mut q = q.borrow_mut();
            let mut n = 0;
            // Popped before it is checked: a frame that fails a check
            // must not stay queued for the next input.
            while let Some(f) = q.pop_vec() {
                if keep {
                    out.push(f.clone());
                }
                check::frame(&ctx, &f, to_broadcast);
                n += 1;
            }
            n
        })
    }

    fn poll(&mut self) {
        let now = self.now;
        // The driver polls until poll_at is in the future; a stack that
        // keeps saying "now" without sending makes it spin.
        for _ in 0..8 {
            QUEUE.with(|q| self.st.poll(now, &mut *q.borrow_mut()));
            self.drain(false);
            match self.st.poll_at() {
                Some(t) if t <= now => continue,
                _ => return,
            }
        }
        panic!("poll_at stays at now after 8 polls: the driver would spin");
    }

    /// One record: move the clock, receive the frame, run the
    /// application, poll.
    pub fn step(&mut self, ctl: u8, bytes: &[u8]) {
        self.out.clear();
        let step = STEPS_MS[usize::from(ctl >> 1) & 7];
        self.now += Duration::from_millis(step);
        let mut f = bytes.to_vec();
        if ctl & 1 == 0 {
            fix_checksums(&mut f);
        }
        let bcast = check::input_is_broadcast(&self.ctx, &f);
        let now = self.now;
        QUEUE.with(|q| self.st.receive(now, &f, &mut *q.borrow_mut()));
        self.drain(bcast);
        self.bytes_in += f.len();
        self.app(ctl);
        self.poll();
        self.check_heap();
    }

    fn app(&mut self, ctl: u8) {
        if ctl & 0x10 != 0 {
            while let Ok(c) = self.st.tcp_accept(self.listener) {
                if self.conns.len() < 8 {
                    self.conns.push(c);
                }
            }
            let mut buf = [0u8; 2048];
            for &c in &self.conns {
                while let Ok(n @ 1..) = self.st.tcp_recv(c, &mut buf) {
                    let _ = self.st.tcp_send(c, &buf[..n]);
                    self.bytes_in += n;
                }
            }
            // Echo datagrams back; errors that came back are read and
            // dropped, as recho does.
            for _ in 0..256 {
                match self.st.udp_recv_from(self.udp, &mut buf) {
                    Ok((n, from)) => {
                        let _ = self.st.udp_send_to(self.udp, from, &buf[..n]);
                    }
                    Err(Error::WouldBlock | Error::BadHandle) => break,
                    Err(_) => {}
                }
            }
        }
        if ctl & 0x20 != 0 && !self.conns.is_empty() {
            let c = self.conns.remove(0);
            let _ = self.st.tcp_close(c);
        }
        if ctl & 0x40 != 0 {
            let data = [b'x'; 4000];
            for &c in &self.conns {
                if let Ok(n) = self.st.tcp_send(c, &data) {
                    self.bytes_in += n;
                }
            }
        }
        if ctl & 0x80 != 0 && !self.conns.is_empty() {
            let c = self.conns.remove(0);
            let _ = self.st.tcp_abort(c);
        }
    }

    fn check_heap(&self) {
        let grown = alloc::live().saturating_sub(self.heap_base);
        let allowed = HEAP_SLACK + HEAP_PER_BYTE * self.bytes_in;
        assert!(
            grown <= allowed,
            "heap grew by {grown} bytes for {} bytes of input",
            self.bytes_in
        );
    }

    /// After the last record: let every timer run out (retransmissions,
    /// reassembly and ARP timeouts, TIME-WAIT), checking what is sent.
    pub fn finish(&mut self) {
        self.out.clear();
        let end = self.now + Duration::from_secs(600);
        for _ in 0..200 {
            match self.st.poll_at() {
                Some(t) if t <= end => self.now = self.now.max(t),
                _ => break,
            }
            self.poll();
        }
        self.check_heap();
    }
}

impl Default for StackRun {
    fn default() -> StackRun {
        StackRun::new()
    }
}

pub fn run(data: &[u8]) {
    let mut r = StackRun::new();
    for rec in records(data) {
        r.step(rec.ctl, rec.bytes);
    }
    r.finish();
}

/// The input and every frame rnet sent, in tcpdump's words: for a crash
/// report.
pub fn explain(data: &[u8]) -> String {
    use rnet::trace::{Detail, describe};
    use std::fmt::Write;
    let d = Detail {
        link: false,
        verbose: true,
    };
    let mut s = String::new();
    let mut r = StackRun::with_out(true);
    for (i, rec) in records(data).enumerate() {
        let mut f = rec.bytes.to_vec();
        if rec.ctl & 1 == 0 {
            fix_checksums(&mut f);
        }
        let t = r.now
            + Duration::from_millis(STEPS_MS[usize::from(rec.ctl >> 1) & 7]);
        let _ = writeln!(
            s,
            "#{i} ctl {:#04x} t={t} In  {}",
            rec.ctl,
            describe(&f, d)
        );
        let c = crate::crash::catch(|| r.step(rec.ctl, rec.bytes));
        for o in &r.out {
            let _ = writeln!(s, "        Out {}", describe(o, d));
        }
        if let Some(c) = c {
            let _ = writeln!(s, "PANIC {}: {}", c.sig, c.msg);
            return s;
        }
    }
    let c = crate::crash::catch(|| r.finish());
    for o in &r.out {
        let _ = writeln!(s, "finish  Out {}", describe(o, d));
    }
    if let Some(c) = c {
        let _ = writeln!(s, "PANIC in finish {}: {}", c.sig, c.msg);
    }
    s
}
