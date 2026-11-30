//! The executor in virtual time: its stack on a simulated wire to a peer
//! stack, which a closure drives the way `Sim::run_until` drives one. Time
//! jumps to the next event, so a test that waits through a 60-second
//! timeout runs in microseconds, and every run gives the same result.

use super::Driver;
use crate::buf::FrameQueue;
use crate::config::Config;
use crate::stack::Stack;
use crate::time::{Duration, Instant, earliest};
use std::io;

/// The peer's application: called after the peer has received what was
/// due and before it polls, with the virtual time.
pub type PeerApp = Box<dyn FnMut(&mut Stack, Instant)>;

pub struct SimDriver {
    pub now: Instant,
    pub peer: Stack,
    pub app: PeerApp,
    /// One-way delay of the wire.
    pub delay: Duration,
    /// Virtual time after which `wait` gives up with an error: a test
    /// whose tasks wait for something that never comes fails instead of
    /// hanging.
    pub limit: Instant,
    /// Frames sent: (time, sent by the executor's stack, frame).
    pub capture: Vec<(Instant, bool, Vec<u8>)>,
    to_us: Vec<(Instant, Vec<u8>)>,
    to_peer: Vec<(Instant, Vec<u8>)>,
    q_us: FrameQueue,
    q_peer: FrameQueue,
}

impl SimDriver {
    /// A peer with configuration `peer`, driven by `app`, 100 us away.
    pub fn new(peer: Config, app: PeerApp) -> SimDriver {
        let frame = peer.mtu + 14;
        SimDriver {
            now: Instant::ZERO,
            peer: Stack::new(peer),
            app,
            delay: Duration::from_micros(100),
            limit: Instant::from_millis(3_600_000),
            capture: Vec::new(),
            to_us: Vec::new(),
            to_peer: Vec::new(),
            q_us: FrameQueue::new(1024, frame.max(60)),
            q_peer: FrameQueue::new(1024, frame.max(60)),
        }
    }

    /// One step of the peer at `self.now`: frames due, its application,
    /// its poll, and what it sent onto the wire.
    fn step_peer(&mut self) {
        let now = self.now;
        let (due, later): (Vec<_>, Vec<_>) =
            self.to_peer.drain(..).partition(|f| f.0 <= now);
        self.to_peer = later;
        for (_, f) in due {
            self.peer.receive(now, &f, &mut self.q_peer);
        }
        (self.app)(&mut self.peer, now);
        self.peer.poll(now, &mut self.q_peer);
        while let Some(f) = self.q_peer.pop_vec() {
            self.capture.push((now, false, f.clone()));
            self.to_us.push((now + self.delay, f));
        }
    }

    fn next_event(&self) -> Option<Instant> {
        let wire = self.to_us.iter().chain(&self.to_peer).map(|f| f.0).min();
        earliest(wire, self.peer.poll_at()).map(|t| t.max(self.now))
    }
}

impl Driver for SimDriver {
    fn now(&mut self) -> Instant {
        self.now
    }

    fn receive(&mut self, stack: &mut Stack, now: Instant) -> io::Result<()> {
        let (due, later): (Vec<_>, Vec<_>) =
            self.to_us.drain(..).partition(|f| f.0 <= now);
        self.to_us = later;
        for (_, f) in due {
            stack.receive(now, &f, &mut self.q_us);
        }
        Ok(())
    }

    fn transmit(&mut self, stack: &mut Stack, now: Instant) -> io::Result<()> {
        stack.poll(now, &mut self.q_us);
        while let Some(f) = self.q_us.pop_vec() {
            self.capture.push((now, true, f.clone()));
            self.to_peer.push((now + self.delay, f));
        }
        Ok(())
    }

    fn wait(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        // The peer gets a turn every time the executor sleeps.
        self.step_peer();
        loop {
            if self.to_us.iter().any(|f| f.0 <= self.now)
                || deadline.is_some_and(|d| d <= self.now)
            {
                return Ok(());
            }
            let Some(t) = earliest(self.next_event(), deadline) else {
                return Err(io::Error::other("sim: nothing will ever happen"));
            };
            if t > self.limit {
                return Err(io::Error::other("sim: time limit reached"));
            }
            self.now = t.max(self.now);
            self.step_peer();
        }
    }
}
