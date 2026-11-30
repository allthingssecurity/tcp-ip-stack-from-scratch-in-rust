//! What the executor needs from the world outside the stack: a clock,
//! frames in and out, and a way to sleep. `DevDriver` is a real device
//! (TAP or AF_XDP) with the real clock; `SimDriver` (sim.rs) is a wire to
//! a second stack in virtual time.

use crate::dev::{self, Device};
use crate::run::{self, Clock, RX_BATCH};
use crate::stack::Stack;
use crate::time::Instant;
use std::io;

pub trait Driver {
    fn now(&mut self) -> Instant;

    /// Hands the stack the frames that have arrived (a batch of them).
    fn receive(&mut self, stack: &mut Stack, now: Instant) -> io::Result<()>;

    /// Lets the stack send (`Stack::poll`) and puts its frames on the link.
    fn transmit(&mut self, stack: &mut Stack, now: Instant) -> io::Result<()>;

    /// Sleeps until a frame may have arrived or `deadline` has passed
    /// (`None`: no limit).
    fn wait(&mut self, deadline: Option<Instant>) -> io::Result<()>;
}

/// A device and the real clock: the same work `rnet::run` does, cut into
/// the three steps the executor puts its tasks between.
#[derive(Debug)]
pub struct DevDriver<D: Device> {
    pub dev: D,
    pub clock: Clock,
}

impl<D: Device> DevDriver<D> {
    pub fn new(dev: D, clock: Clock) -> DevDriver<D> {
        DevDriver { dev, clock }
    }
}

impl<D: Device> Driver for DevDriver<D> {
    fn now(&mut self) -> Instant {
        self.clock.now()
    }

    fn receive(&mut self, stack: &mut Stack, now: Instant) -> io::Result<()> {
        self.dev
            .recv(RX_BATCH, &mut |frame, tx| stack.receive(now, frame, tx))?;
        run::print_trace(stack, &self.clock);
        Ok(())
    }

    fn transmit(&mut self, stack: &mut Stack, now: Instant) -> io::Result<()> {
        stack.poll(now, self.dev.tx());
        self.dev.flush()?;
        run::print_trace(stack, &self.clock);
        Ok(())
    }

    fn wait(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        let timeout = deadline.map(|d| d.since(self.clock.now()));
        dev::wait_readable(self.dev.as_raw_fd(), timeout)?;
        Ok(())
    }
}
