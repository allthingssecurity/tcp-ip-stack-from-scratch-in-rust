//! Devices: where frames come from and go to. This module and its
//! children are the only place in rnet with `unsafe` code; every block
//! says why it is sound.
//!
//! A device lends each received frame to a callback instead of copying it
//! out, and hands the same callback its transmit side, so the stack can
//! write an answer while the request is still borrowed. A TAP device
//! copies once per frame either way (read(2) and write(2)); the AF_XDP
//! device of chapter 14 (`xsk`) lends frames that live in its UMEM and
//! hands out UMEM frames to write answers into. `NetDev` is whichever of
//! the two the command line asked for.

pub mod net;
pub mod rss;
pub mod tap;
pub mod xsk;

pub use net::{DevSpec, NetDev, NetTx};
pub use rss::{Rss, RssPorts};
pub use tap::Tap;
pub use xsk::{Xsk, XskConfig, XskMode};

use crate::buf::Tx;
use crate::time::Duration;
use std::io;
use std::os::fd::{AsRawFd, RawFd};

pub trait Device: AsRawFd {
    type Tx: Tx;

    /// The largest frame the device carries (MTU plus 14).
    fn max_frame(&self) -> usize;

    /// Takes up to `budget` frames that are ready now and calls `rx` with
    /// each one and the transmit side. The frame is valid only during the
    /// call. Never blocks: `Ok(0)` means nothing was ready.
    fn recv(
        &mut self,
        budget: usize,
        rx: &mut dyn FnMut(&[u8], &mut Self::Tx),
    ) -> io::Result<usize>;

    /// The transmit side, for frames that are not answers to a received
    /// one (timers, socket queues).
    fn tx(&mut self) -> &mut Self::Tx;

    /// Hands the queued frames to the kernel. Frames it cannot take now
    /// stay queued for the next flush. Returns how many were sent.
    fn flush(&mut self) -> io::Result<usize>;
}

/// Sleeps until `fd` is readable or `timeout` passes (`None`: no limit).
/// Returns whether it is readable. poll(2) counts milliseconds, so the
/// timeout is rounded up: waking early would only spin.
pub fn wait_readable(fd: RawFd, timeout: Option<Duration>) -> io::Result<bool> {
    let ms = match timeout {
        None => -1,
        Some(d) => {
            let ms = d.as_micros().div_ceil(1000);
            i32::try_from(ms).unwrap_or(i32::MAX)
        }
    };
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `p` is one valid pollfd that outlives the call, and we pass
    // a count of 1.
    let n = unsafe { libc::poll(&mut p, 1, ms) };
    match n {
        -1 => {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(e)
            }
        }
        0 => Ok(false),
        _ => Ok(p.revents & libc::POLLIN != 0),
    }
}

/// Puts SIGPIPE back to its default action, so that a program whose
/// output goes into a pipe that closes early (`rping | grep -q ...`) ends
/// quietly, as C programs do. Rust's runtime ignores SIGPIPE before
/// `main`, which turns the closed pipe into a panic in `println!`.
pub fn default_sigpipe() {
    // SAFETY: SIG_DFL installs no handler of ours, so no code of ours can
    // run in signal context; called at the start of main, before threads.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// Runs the calling thread on `cpu` only (sched_setaffinity(2)), so a
/// stack stays on the CPU that services its NIC queue (chapter 15).
pub fn pin_to_cpu(cpu: usize) -> io::Result<()> {
    if cpu >= libc::CPU_SETSIZE as usize {
        return Err(io::Error::other(format!("no CPU {cpu}")));
    }
    // SAFETY: cpu_set_t is plain bits, so all zeros is a valid empty set;
    // CPU_SET writes inside it (cpu is below CPU_SETSIZE, checked above);
    // sched_setaffinity reads size_of::<cpu_set_t>() bytes of it, and pid
    // 0 means the calling thread.
    let r = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set)
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 64 random bits from the kernel (getrandom(2)), to seed a stack.
pub fn random_seed() -> io::Result<u64> {
    let mut b = [0u8; 8];
    // SAFETY: the pointer and length describe `b`, which is writable and
    // lives until the call returns.
    let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
    if n != 8 {
        return Err(io::Error::last_os_error());
    }
    Ok(u64::from_ne_bytes(b))
}
