//! Long seeded runs (chapter 18). One number, the seed, picks everything:
//! both stacks' switches, the wire's delay and faults, how much each side
//! sends, how it writes and reads, and when the server accepts. The run
//! then moves data both ways and closes, and after every step it checks
//! the wire (`check::Checker`) and the byte streams: every byte arrives,
//! in order, exactly once. A failure prints its seed, and the same seed
//! replays it frame for frame (`rsim --seed N --dump`).

use super::check::Checker;
use super::{Captured, Faults, Side, Sim, lab_configs};
use crate::config::Config;
use crate::rng::Rng;
use crate::socket::Error;
use crate::tcp::{CcAlgo, State};
use crate::time::{Duration, Instant};
use crate::trace::{self, Detail};
use crate::{SocketAddrV4, TcpHandle};
use std::collections::VecDeque;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// What one side's application does.
#[derive(Debug, Clone)]
pub struct App {
    pub bytes: usize,
    /// Largest piece handed to one `tcp_send`.
    pub write_chunk: usize,
    /// Largest piece taken by one `tcp_recv`, and the pause after it (a
    /// slow reader closes the window; zero: read all there is).
    pub read_chunk: usize,
    pub read_pause: Duration,
}

/// Everything a seed decides.
#[derive(Debug, Clone)]
pub struct Plan {
    pub seed: u64,
    pub a: Config,
    pub b: Config,
    pub app_a: App,
    pub app_b: App,
    pub faults: Faults,
    pub delay: Duration,
    /// Transmit queue of each stack, in frames (the TAP device has 256).
    pub queue: usize,
    /// The client writes before its handshake has finished.
    pub early: bool,
    /// The server sends its FIN only after the client's (request and
    /// response, like HTTP); otherwise each side closes as soon as it
    /// has queued everything.
    pub server_waits: bool,
    /// The server calls accept this long after the start.
    pub accept_delay: Duration,
}

fn pick<T: Copy>(r: &mut Rng, xs: &[T]) -> T {
    xs[(r.next_u64() % xs.len() as u64) as usize]
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn random_config(r: &mut Rng, c: &mut Config) {
    let t = &mut c.tcp;
    t.sack = r.next_u64() % 10 < 8;
    t.timestamps = r.next_u64() % 10 < 8;
    t.window_scale = pick(r, &[None, Some(0), Some(2), Some(7), Some(7)]);
    t.nagle = r.next_u64().is_multiple_of(2);
    t.delayed_ack = pick(r, &[None, Some(ms(40)), Some(ms(40)), Some(ms(200))]);
    t.cc = pick(
        r,
        &[CcAlgo::None, CcAlgo::Reno, CcAlgo::NewReno, CcAlgo::Cubic],
    );
    t.recv_buf = pick(r, &[2048, 8192, 65535, 262_144, 4 << 20]);
    if t.window_scale.is_none() {
        t.recv_buf = t.recv_buf.min(65535);
    }
    t.send_buf = pick(r, &[4096, 65536, 262_144]);
    t.mss = pick(r, &[None, None, Some(536), Some(1000)]);
    t.rto_min = pick(r, &[ms(200), ms(1000)]);
}

fn random_app(r: &mut Rng) -> App {
    let read_pause = pick(r, &[ms(0), ms(0), ms(1), ms(20)]);
    let read_chunk = if read_pause.is_zero() {
        pick(r, &[1, 100, 1460, 65536])
    } else {
        pick(r, &[1460, 8192, 65536])
    };
    App {
        bytes: pick(r, &[0, 1, 1000, 50_000, 300_000]),
        write_chunk: pick(r, &[1, 536, 4096, 65536]),
        read_chunk,
        read_pause,
    }
}

impl Plan {
    /// The plan for `seed`; `faults` fixes the faults instead of drawing
    /// them too.
    pub fn random(seed: u64, faults: Option<Faults>) -> Plan {
        let mut r = Rng::new(seed ^ 0x5eed_0018);
        let (mut a, mut b) = lab_configs();
        a.seed = seed.wrapping_mul(2).wrapping_add(1);
        b.seed = seed.wrapping_mul(2).wrapping_add(2);
        random_config(&mut r, &mut a);
        random_config(&mut r, &mut b);
        let delay =
            Duration::from_micros(pick(&mut r, &[50, 1000, 10_000, 30_000]));
        let drawn = Faults {
            loss: pick(&mut r, &[0, 0, 50, 200, 500]),
            dup: pick(&mut r, &[0, 0, 50, 200]),
            reorder: pick(&mut r, &[0, 0, 100, 1000]),
            max_delay: delay * 2 + ms(1),
            corrupt: pick(&mut r, &[0, 0, 50, 200]),
        };
        // A peer that holds ACKs for 200 ms (Linux's TCP_DELACK_MAX) meets
        // an RTO of 200 ms at small RTTs: rnet's RTO is max(SRTT + 4 *
        // RTTVAR, rto_min), Linux's SRTT + max(4 * RTTVAR, rto_min), so
        // Linux never times out there and rnet does, once (seed 3271,
        // warstories-ch18.md). Pair the 200 ms delay with RFC 6298's 1 s.
        if a.tcp.delayed_ack == Some(ms(200)) {
            b.tcp.rto_min = ms(1000);
        }
        if b.tcp.delayed_ack == Some(ms(200)) {
            a.tcp.rto_min = ms(1000);
        }
        let mut app_a = random_app(&mut r);
        let mut app_b = random_app(&mut r);
        // A tiny write size and a big transfer only cost real time.
        for app in [&mut app_a, &mut app_b] {
            if app.write_chunk == 1 {
                app.bytes = app.bytes.min(50_000);
            }
        }
        Plan {
            seed,
            a,
            b,
            app_a,
            app_b,
            faults: faults.unwrap_or(drawn),
            delay,
            queue: 256,
            early: r.next_u64().is_multiple_of(2),
            accept_delay: pick(&mut r, &[ms(0), ms(1), ms(50), ms(500)]),
            server_waits: r.next_u64().is_multiple_of(2),
        }
    }

    /// One line per side and one for the wire.
    pub fn describe(&self) -> String {
        let side = |c: &Config, app: &App| {
            let t = &c.tcp;
            format!(
                "sack={} ts={} ws={} nagle={} delack={} cc={} rbuf={} \
                 sbuf={} mss={} rto_min={}ms | send {} B in <={} B, read \
                 <={} B pause {}ms",
                u8::from(t.sack),
                u8::from(t.timestamps),
                t.window_scale.map_or("off".into(), |s| s.to_string()),
                u8::from(t.nagle),
                t.delayed_ack
                    .map_or("off".into(), |d| format!("{}ms", d.as_millis())),
                cc_name(t.cc),
                t.recv_buf,
                t.send_buf,
                t.mss.map_or("auto".into(), |m| m.to_string()),
                t.rto_min.as_millis(),
                app.bytes,
                app.write_chunk,
                app.read_chunk,
                app.read_pause.as_millis(),
            )
        };
        format!(
            "  A: {}\n  B: {}\n  wire: delay {} us, {}, queue {}, early \
             write {}, accept after {} ms, server waits for EOF {}",
            side(&self.a, &self.app_a),
            side(&self.b, &self.app_b),
            self.delay.as_micros(),
            self.faults,
            self.queue,
            u8::from(self.early),
            self.accept_delay.as_millis(),
            u8::from(self.server_waits)
        )
    }
}

fn cc_name(c: CcAlgo) -> &'static str {
    match c {
        CcAlgo::None => "none",
        CcAlgo::Reno => "reno",
        CcAlgo::NewReno => "newreno",
        CcAlgo::Cubic => "cubic",
    }
}

/// What a passing run did.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub virtual_time: Duration,
    pub frames: u64,
    pub segments: u64,
    pub bytes: usize,
    pub retransmits: u64,
    pub timeouts: u64,
}

/// One side's application state.
struct End {
    side: Side,
    h: Option<TcpHandle>,
    app: App,
    data: Vec<u8>,
    sent: usize,
    shut: bool,
    got: usize,
    eof: bool,
    next_read: Instant,
    closed: bool,
}

impl End {
    fn new(side: Side, app: App, seed: u64) -> End {
        let mut r = Rng::new(seed);
        let data = (0..app.bytes).map(|_| r.next_u64() as u8).collect();
        End {
            side,
            h: None,
            app,
            data,
            sent: 0,
            shut: false,
            got: 0,
            eof: false,
            next_read: Instant::ZERO,
            closed: false,
        }
    }

    fn name(&self) -> &'static str {
        if self.side == Side::A { "A" } else { "B" }
    }

    /// Queues more data, and the FIN once everything is queued.
    fn write(&mut self, sim: &mut Sim, close: bool) -> Result<(), String> {
        let Some(h) = self.h else { return Ok(()) };
        let s = sim.stack(self.side);
        while self.sent < self.data.len() {
            let end = self.data.len().min(self.sent + self.app.write_chunk);
            match s.tcp_send(h, &self.data[self.sent..end]) {
                Ok(n) => self.sent += n,
                Err(Error::WouldBlock) => return Ok(()),
                Err(e) => return Err(format!("{}: send: {e:?}", self.name())),
            }
        }
        // A FIN before the handshake has finished would be a close in
        // SYN-SENT, which deletes the connection (RFC 9293 3.10.4).
        let open = s.tcp_state(h).is_ok_and(|st| st.is_synchronized());
        if !self.shut && open && close {
            s.tcp_shutdown(h)
                .map_err(|e| format!("{}: shutdown: {e:?}", self.name()))?;
            self.shut = true;
        }
        Ok(())
    }

    /// Reads what has arrived and checks it against what the other side
    /// sent: same bytes, same order, nothing twice, nothing missing.
    fn read(&mut self, sim: &mut Sim, peer: &[u8]) -> Result<(), String> {
        let Some(h) = self.h else { return Ok(()) };
        let now = sim.now;
        if self.eof || now < self.next_read {
            return Ok(());
        }
        let mut buf = vec![0u8; self.app.read_chunk];
        loop {
            match sim.stack(self.side).tcp_recv(h, &mut buf) {
                Ok(0) => {
                    if self.got != peer.len() {
                        return Err(format!(
                            "{}: EOF after {} of {} bytes",
                            self.name(),
                            self.got,
                            peer.len()
                        ));
                    }
                    self.eof = true;
                    return Ok(());
                }
                Ok(n) => {
                    let want = peer.get(self.got..self.got + n);
                    if want != Some(&buf[..n]) {
                        let at = (0..n)
                            .find(|&i| peer.get(self.got + i) != Some(&buf[i]))
                            .unwrap_or(0);
                        return Err(format!(
                            "{}: byte {} of the stream is wrong (or was \
                             never sent: {} sent)",
                            self.name(),
                            self.got + at,
                            peer.len()
                        ));
                    }
                    self.got += n;
                    if !self.app.read_pause.is_zero() {
                        self.next_read = now + self.app.read_pause;
                        return Ok(());
                    }
                }
                Err(Error::WouldBlock) => return Ok(()),
                Err(e) => return Err(format!("{}: recv: {e:?}", self.name())),
            }
        }
    }
}

fn line(c: &Captured) -> String {
    let dir = if c.from == Side::A { "A>B" } else { "B>A" };
    let lost = if c.dropped { " [dropped]" } else { "" };
    let text = trace::describe(&c.frame, Detail::default());
    format!("{} {dir} {text}{lost}", c.at)
}

/// Runs `plan` for at most `limit` of virtual time. `out` sees every
/// frame (for a full dump); a failure carries the last `keep` frames.
pub fn run(
    plan: &Plan,
    limit: Duration,
    keep: usize,
    out: &mut dyn FnMut(&Captured),
) -> Result<Report, String> {
    let mut sim = Sim::new(plan.a.clone(), plan.b.clone());
    sim.delay = plan.delay;
    sim.set_queue_slots(plan.queue);
    if !plan.faults.is_none() {
        sim.mangle = Some(plan.faults.mangle(plan.seed ^ 0xfa17));
    }
    let mut a = End::new(Side::A, plan.app_a.clone(), plan.seed ^ 0xa);
    let mut b = End::new(Side::B, plan.app_b.clone(), plan.seed ^ 0xb);
    let l = sim
        .b
        .tcp_listen(7, 8)
        .map_err(|e| format!("listen {e:?}"))?;
    let to = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 7);
    a.h = Some(sim.a.tcp_connect(0, to).map_err(|e| format!("{e:?}"))?);
    let accept_at = Instant::ZERO + plan.accept_delay;
    let mut ck = Checker::new();
    let mut recent: VecDeque<Captured> = VecDeque::new();
    let mut fail: Option<String> = None;

    let mut check = |sim: &mut Sim, recent: &mut VecDeque<Captured>| {
        for c in sim.capture.drain(..) {
            out(&c);
            let r = ck.check(&c);
            if recent.len() == keep {
                recent.pop_front();
            }
            recent.push_back(c);
            r?;
        }
        Ok::<(), String>(())
    };

    // Virtual time must move: a stack that keeps sending in one instant
    // would otherwise hang the run in real time (warstories-ch18.md 4).
    let (mut last_t, mut same) = (Instant::ZERO, 0u32);
    let done = sim.run_until(limit, |sim| {
        let step = (|| {
            let frames = sim.capture.len() as u32;
            check(sim, &mut recent)?;
            if sim.now == last_t {
                same += 1 + frames;
                if same > 100_000 {
                    let e = "100000 frames and steps without time moving";
                    return Err(e.into());
                }
            } else {
                (last_t, same) = (sim.now, 0);
            }
            if b.h.is_none() && sim.now >= accept_at {
                b.h = sim.b.tcp_accept(l).ok();
            }
            let a_ready =
                a.h.is_some_and(|h| sim.a.tcp_state(h) != Ok(State::SynSent));
            // Read first: a server that waits for the client's EOF
            // answers with its FIN in the same turn.
            a.read(sim, &b.data)?;
            b.read(sim, &a.data)?;
            if plan.early || a_ready {
                a.write(sim, true)?;
            }
            b.write(sim, !plan.server_waits || b.eof)?;
            for e in [&mut a, &mut b] {
                if let Some(h) = e.h
                    && let Ok(Some(err)) = sim.stack(e.side).tcp_error(h)
                {
                    let n = e.name();
                    return Err(format!("{n}: connection error {err:?}"));
                }
            }
            // Both directions complete: close, and let the FINs finish.
            if a.eof && b.eof && a.shut && b.shut {
                for e in [&mut a, &mut b] {
                    if let (Some(h), false) = (e.h, e.closed) {
                        let _ = sim.stack(e.side).tcp_close(h);
                        e.closed = true;
                    }
                }
                return Ok(true);
            }
            let wakes = [
                (b.h.is_none()).then_some(accept_at),
                Some(a.next_read),
                Some(b.next_read),
            ];
            let now = sim.now;
            let later = wakes.into_iter().flatten().filter(|&t| t > now);
            sim.app_wake = later.min();
            Ok(false)
        })();
        match step {
            Ok(d) => d,
            Err(e) => {
                fail = Some(format!("t={}: {e}", sim.now));
                true
            }
        }
    });
    if fail.is_none() {
        // The last ACKs and FINs, checked too.
        sim.app_wake = None;
        sim.run_for(Duration::from_secs(1));
        if let Err(e) = check(&mut sim, &mut recent) {
            fail = Some(e);
        }
    }
    let info = |s: &crate::Stack, h: Option<TcpHandle>| {
        h.and_then(|h| s.tcp_info(h).ok())
            .map_or("no connection".into(), |i| {
                format!(
                    "SND.UNA {} SND.NXT {} RCV.NXT {} | {i}",
                    i.snd_una.0, i.snd_nxt.0, i.rcv_nxt.0
                )
            })
    };
    let states =
        format!("\n  A: {}\n  B: {}", info(&sim.a, a.h), info(&sim.b, b.h));
    if fail.is_none() && !done {
        fail = Some(format!(
            "not finished after {} s of virtual time: A queued {} of {} \
             and read {} of {}; B queued {} of {} and read {} of {}",
            limit.as_secs(),
            a.sent,
            a.data.len(),
            a.got,
            b.data.len(),
            b.sent,
            b.data.len(),
            b.got,
            a.data.len()
        ));
    }
    let (sa, sb) = (sim.a.stats(), sim.b.stats());
    let retransmits = sa.tcp_retransmits + sb.tcp_retransmits;
    let timeouts = sa.tcp_timeouts + sb.tcp_timeouts;
    // A wire that loses nothing gives no reason to send anything twice.
    if fail.is_none() && plan.faults.is_none() && retransmits + timeouts > 0 {
        fail = Some(format!(
            "{retransmits} retransmissions and {timeouts} timeouts on a \
             wire that lost nothing (tx_no_room A {} B {})",
            sa.tx_no_room, sb.tx_no_room
        ));
    }
    if let Some(f) = fail {
        let mut s = format!("{f}{states}\n  last {} frames:\n", recent.len());
        for c in &recent {
            let _ = writeln!(s, "    {}", line(c));
        }
        return Err(s);
    }
    Ok(Report {
        virtual_time: sim.now - Instant::ZERO,
        frames: ck.frames,
        segments: ck.segments,
        bytes: a.data.len() + b.data.len(),
        retransmits,
        timeouts,
    })
}

/// The frame as a dump line, for `rsim --dump`.
pub fn dump_line(c: &Captured) -> String {
    line(c)
}
