//! Two stacks and a wire in virtual time: the test harness. Nothing here
//! sleeps or touches a device. Time jumps straight to the next event (a
//! frame arriving, a stack timer), so a test of a 30-second timeout runs
//! in microseconds, and the same test gives the same result every run.
//! Part II's TCP tests grow from here; chapter 18 adds seeded faults
//! (`Faults`), invariants checked on the wire (`check`), long seeded runs
//! (`seeded`) and a packetdrill-style script runner (`script`).

pub mod check;
pub mod script;
pub mod seeded;

use crate::buf::FrameQueue;
use crate::config::Config;
use crate::eth::MacAddr;
use crate::rng::Rng;
use crate::stack::Stack;
use crate::time::{Duration, Instant, earliest};
use crate::trace::{self, Detail};
use std::fmt::Write;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

/// A frame as it went onto the wire, like a line of a capture.
#[derive(Debug, Clone)]
pub struct Captured {
    pub at: Instant,
    pub from: Side,
    pub frame: Vec<u8>,
    pub dropped: bool,
}

/// Decides the fate of each frame on the wire: true drops it.
pub type DropFn = Box<dyn FnMut(&Captured) -> bool>;

/// Extra delay for each frame on top of `Sim::delay`: frames given
/// different delays arrive out of order.
pub type JitterFn = Box<dyn FnMut(&Captured) -> Duration>;

/// The whole fate of a frame (chapter 18): the copies the wire delivers,
/// each with its extra delay and its bytes. None drops the frame, two
/// duplicate it, changed bytes corrupt it.
pub type MangleFn = Box<dyn FnMut(&Captured) -> Vec<(Duration, Vec<u8>)>>;

/// Seeded faults (chapter 18). Each frame is lost, duplicated, held back
/// or has one bit flipped, with these chances in parts per 10,000. The
/// fate of the n-th frame depends only on the seed, so a run that fails
/// fails again, frame for frame, when it is given the same seed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Faults {
    pub loss: u32,
    pub dup: u32,
    pub reorder: u32,
    /// The most extra delay a held-back frame gets.
    pub max_delay: Duration,
    pub corrupt: u32,
}

/// True with a chance of `p` in 10,000.
fn chance(rng: &mut Rng, p: u32) -> bool {
    rng.next_u64() % 10_000 < u64::from(p)
}

impl Faults {
    /// `loss=2%,dup=0.5%,reorder=5%,delay=3ms,corrupt=1%` (any subset;
    /// `none` for no faults).
    pub fn parse(spec: &str) -> Result<Faults, String> {
        let mut f = Faults::default();
        for kv in spec.split(',').filter(|s| !s.is_empty() && *s != "none") {
            let (k, v) = kv.split_once('=').ok_or(format!("{kv}: no ="))?;
            let bad = || format!("faults: bad value {v:?} for {k}");
            if k == "delay" {
                let v = v.trim_end_matches("ms");
                let ms: f64 = v.parse().map_err(|_| bad())?;
                f.max_delay = Duration::from_micros((ms * 1000.0) as u64);
                continue;
            }
            let pct: f64 =
                v.trim_end_matches('%').parse().map_err(|_| bad())?;
            if !(0.0..=100.0).contains(&pct) {
                return Err(bad());
            }
            let p = (pct * 100.0).round() as u32;
            match k {
                "loss" => f.loss = p,
                "dup" => f.dup = p,
                "reorder" => f.reorder = p,
                "corrupt" => f.corrupt = p,
                _ => return Err(format!("faults: unknown key {k}")),
            }
        }
        Ok(f)
    }

    pub fn is_none(&self) -> bool {
        self.loss + self.dup + self.reorder + self.corrupt == 0
    }

    /// The wire's behaviour for `Sim::mangle`, from `seed`.
    pub fn mangle(self, seed: u64) -> MangleFn {
        let mut rng = Rng::new(seed);
        let max = self.max_delay.as_micros() as u64;
        Box::new(move |c: &Captured| {
            if chance(&mut rng, self.loss) {
                return Vec::new();
            }
            let n = if chance(&mut rng, self.dup) { 2 } else { 1 };
            (0..n)
                .map(|_| {
                    let mut f = c.frame.clone();
                    let extra = if max > 0 && chance(&mut rng, self.reorder) {
                        Duration::from_micros(1 + rng.next_u64() % max)
                    } else {
                        Duration::ZERO
                    };
                    // One flipped bit after the Ethernet header: the IP or
                    // TCP checksum must catch it (or it lands in padding).
                    if f.len() > 14 && chance(&mut rng, self.corrupt) {
                        let i = 14 + (rng.next_u64() as usize) % (f.len() - 14);
                        f[i] ^= 1 << (rng.next_u64() % 8);
                    }
                    (extra, f)
                })
                .collect()
        })
    }
}

impl std::fmt::Display for Faults {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let p = |x: u32| format!("{}.{:02}%", x / 100, x % 100);
        write!(
            f,
            "loss {} dup {} reorder {} (up to {} us) corrupt {}",
            p(self.loss),
            p(self.dup),
            p(self.reorder),
            self.max_delay.as_micros(),
            p(self.corrupt)
        )
    }
}

pub struct Sim {
    pub now: Instant,
    pub a: Stack,
    pub b: Stack,
    /// One-way delay of the wire.
    pub delay: Duration,
    /// Scripted loss; `None` delivers everything.
    pub drop: Option<DropFn>,
    /// Scripted reordering; `None` keeps the wire in order.
    pub jitter: Option<JitterFn>,
    /// Seeded faults of every kind; when set, `drop` and `jitter` are
    /// not consulted.
    pub mangle: Option<MangleFn>,
    /// Every frame either side sent, dropped ones included.
    pub capture: Vec<Captured>,
    /// When the application wants a turn although nothing else happens
    /// then (a reader that pauses, a delayed accept); `run_until` steps
    /// to it like to any other event.
    pub app_wake: Option<Instant>,
    wire: Vec<(Instant, Side, Vec<u8>)>,
    qa: FrameQueue,
    qb: FrameQueue,
}

/// A at 10.0.0.1 (02:00:00:00:00:01, no gateway), the kernel's place on
/// tap0; B at rnet's default 10.0.0.2. Fixed seeds: every run is the same.
pub fn lab_configs() -> (Config, Config) {
    let a = Config {
        mac: MacAddr([2, 0, 0, 0, 0, 1]),
        ip: Ipv4Addr::new(10, 0, 0, 1),
        gateway: None,
        seed: 1,
        ..Config::default()
    };
    let b = Config {
        seed: 2,
        ..Config::default()
    };
    (a, b)
}

impl Sim {
    pub fn new(a: Config, b: Config) -> Sim {
        let fa = a.mtu + 14;
        let fb = b.mtu + 14;
        Sim {
            now: Instant::ZERO,
            a: Stack::new(a),
            b: Stack::new(b),
            delay: Duration::from_micros(100),
            drop: None,
            jitter: None,
            mangle: None,
            capture: Vec::new(),
            app_wake: None,
            wire: Vec::new(),
            qa: FrameQueue::new(1024, fa.max(60)),
            qb: FrameQueue::new(1024, fb.max(60)),
        }
    }

    /// Two stacks set up like the lab's tap0 (see `lab_configs`).
    pub fn pair() -> Sim {
        let (a, b) = lab_configs();
        Sim::new(a, b)
    }

    /// Gives each side's transmit queue `slots` frames (default 1024).
    /// The TAP device's queue holds 256 (`dev/tap.rs`): a burst larger
    /// than that is what chapters 9 and 11 lost on tap0.
    pub fn set_queue_slots(&mut self, slots: usize) {
        let fa = (self.a.config().mtu + 14).max(60);
        let fb = (self.b.config().mtu + 14).max(60);
        self.qa = FrameQueue::new(slots, fa);
        self.qb = FrameQueue::new(slots, fb);
    }

    pub fn stack(&mut self, side: Side) -> &mut Stack {
        match side {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }

    /// When something next happens, if anything will.
    pub fn next_event(&self) -> Option<Instant> {
        let wire = self.wire.iter().map(|w| w.0).min();
        let stacks = earliest(self.a.poll_at(), self.b.poll_at());
        let app = self.app_wake.filter(|&t| t > self.now);
        earliest(earliest(wire, stacks), app).map(|t| t.max(self.now))
    }

    /// Moves time to the next event and handles everything due then.
    /// Returns false when nothing is scheduled.
    pub fn step(&mut self) -> bool {
        self.step_with(&mut |_| false).is_some()
    }

    /// One step, with `app` run where the driver loop runs the
    /// application: after the frames due now have been received, before
    /// the stacks are polled (so an answer it queues leaves in this step,
    /// and a TCP ACK can ride on it). Returns what `app` said, or `None`
    /// when nothing is scheduled.
    fn step_with(
        &mut self,
        app: &mut dyn FnMut(&mut Sim) -> bool,
    ) -> Option<bool> {
        let t = self.next_event()?;
        self.now = t;
        let now = self.now;
        let (due, later): (Vec<_>, Vec<_>) =
            self.wire.drain(..).partition(|w| w.0 <= now);
        self.wire = later;
        for (_, to, frame) in due {
            match to {
                Side::A => self.a.receive(now, &frame, &mut self.qa),
                Side::B => self.b.receive(now, &frame, &mut self.qb),
            }
        }
        let done = app(self);
        self.a.poll(now, &mut self.qa);
        self.b.poll(now, &mut self.qb);
        self.transmit();
        Some(done)
    }

    fn transmit(&mut self) {
        for from in [Side::A, Side::B] {
            loop {
                let q = match from {
                    Side::A => &mut self.qa,
                    Side::B => &mut self.qb,
                };
                let Some(frame) = q.pop_vec() else { break };
                let mut c = Captured {
                    at: self.now,
                    from,
                    frame,
                    dropped: false,
                };
                let to = match from {
                    Side::A => Side::B,
                    Side::B => Side::A,
                };
                if let Some(mangle) = self.mangle.as_mut() {
                    let copies = mangle(&c);
                    c.dropped = copies.is_empty();
                    for (extra, f) in copies {
                        self.wire.push((self.now + self.delay + extra, to, f));
                    }
                    self.capture.push(c);
                    continue;
                }
                if let Some(drop) = self.drop.as_mut() {
                    c.dropped = drop(&c);
                }
                if !c.dropped {
                    let extra =
                        self.jitter.as_mut().map_or(Duration::ZERO, |j| j(&c));
                    self.wire.push((
                        self.now + self.delay + extra,
                        to,
                        c.frame.clone(),
                    ));
                }
                self.capture.push(c);
            }
        }
    }

    /// Runs every event in the next `d`, then sets the clock to its end.
    pub fn run_for(&mut self, d: Duration) {
        let end = self.now + d;
        while self.next_event().is_some_and(|t| t <= end) {
            self.step();
        }
        self.now = end;
    }

    /// Steps until `done` returns true or `limit` of virtual time has
    /// passed. `done` plays the application: it is called once first,
    /// then in every step between receiving and polling, and may use the
    /// stacks' sockets. Returns what `done` last said.
    pub fn run_until(
        &mut self,
        limit: Duration,
        mut done: impl FnMut(&mut Sim) -> bool,
    ) -> bool {
        let end = self.now + limit;
        if done(self) {
            return true;
        }
        loop {
            match self.next_event() {
                Some(t) if t <= end => {
                    if self.step_with(&mut done) == Some(true) {
                        return true;
                    }
                }
                _ => {
                    self.now = end;
                    return done(self);
                }
            }
        }
    }

    /// The capture as text, one frame per line, in tcpdump's words.
    pub fn dump(&self) -> String {
        let mut s = String::new();
        for c in &self.capture {
            let dir = match c.from {
                Side::A => "A>B",
                Side::B => "B>A",
            };
            let lost = if c.dropped { " [dropped]" } else { "" };
            let text = trace::describe(&c.frame, Detail::default());
            let _ = writeln!(s, "{} {dir} {text}{lost}", c.at);
        }
        s
    }
}
