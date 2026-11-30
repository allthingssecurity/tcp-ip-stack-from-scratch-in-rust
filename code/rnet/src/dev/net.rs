//! The device an application asked for on the command line, behind one
//! type, so that the programs of Part I run unchanged on a TAP device or
//! on a NIC queue through AF_XDP:
//!
//! ```text
//! --dev tap0                 TAP device tap0 (chapter 2)
//! --dev tap:tap0             the same
//! --dev xsk:ens4:0           AF_XDP on queue 0 of ens4, zero-copy
//! --dev xsk:ens4:0:copy      the same in copy mode
//! ```
//!
//! Zero-copy is the default and is never downgraded: if the driver
//! cannot do it, opening fails and says so.

use super::xsk::{self, Xsk, XskConfig, XskMode, XskRx, XskTx};
use super::{Device, Tap};
use crate::buf::{FrameQueue, Tx};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevSpec {
    Tap(String),
    Xsk {
        iface: String,
        queue: u32,
        mode: XskMode,
    },
}

impl FromStr for DevSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<DevSpec, String> {
        let bad = || {
            format!(
                "bad device {s:?}: NAME, tap:NAME or xsk:IFACE:QUEUE[:zc|copy]"
            )
        };
        let parts: Vec<&str> = s.split(':').collect();
        match parts.as_slice() {
            [name] | ["tap", name] if !name.is_empty() => {
                Ok(DevSpec::Tap(name.to_string()))
            }
            ["xsk", iface, queue, rest @ ..] if !iface.is_empty() => {
                let queue = queue.parse().map_err(|_| bad())?;
                let mode = match rest {
                    [] | ["zc"] => XskMode::ZeroCopy,
                    ["copy"] => XskMode::Copy,
                    _ => return Err(bad()),
                };
                Ok(DevSpec::Xsk {
                    iface: iface.to_string(),
                    queue,
                    mode,
                })
            }
            _ => Err(bad()),
        }
    }
}

/// The transmit side of a [`NetDev`]. There is one per device, so the
/// size difference between the variants costs nothing; boxing the big
/// one would cost a pointer chase per frame.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum NetTx {
    Queue(FrameQueue),
    Xsk(XskTx),
}

impl Tx for NetTx {
    fn alloc(&mut self, len: usize) -> Option<&mut [u8]> {
        match self {
            NetTx::Queue(q) => q.alloc(len),
            NetTx::Xsk(x) => x.alloc(len),
        }
    }

    fn room(&self) -> usize {
        match self {
            NetTx::Queue(q) => q.room(),
            NetTx::Xsk(x) => x.room(),
        }
    }
}

#[derive(Debug)]
enum Rx {
    Tap(Tap),
    Xsk(XskRx),
}

/// A TAP device or an AF_XDP socket. The transmit side lives next to
/// the receive side rather than inside it, so `recv` can lend both.
#[derive(Debug)]
pub struct NetDev {
    rx: Rx,
    tx: NetTx,
    max_frame: usize,
    describe: Option<String>,
    /// Print the AF_XDP counters when the device is dropped (`--stats`),
    /// so the applications need no code for it.
    report_on_drop: bool,
}

impl NetDev {
    pub fn open(
        spec: &DevSpec,
        mtu: usize,
        report: bool,
    ) -> io::Result<NetDev> {
        match spec {
            DevSpec::Tap(name) => {
                let mut tap = Tap::open(name, mtu)?;
                // Take the TAP's own queue: NetDev lends it as a NetTx.
                let q = std::mem::replace(tap.tx(), FrameQueue::new(0, 0));
                Ok(NetDev {
                    max_frame: tap.max_frame(),
                    rx: Rx::Tap(tap),
                    tx: NetTx::Queue(q),
                    describe: None,
                    report_on_drop: false,
                })
            }
            DevSpec::Xsk { iface, queue, mode } => {
                let mut cfg = XskConfig::new(iface, *queue, *mode);
                cfg.mtu = mtu;
                let x = Xsk::open(&cfg)?;
                let describe = Some(x.describe());
                let max_frame = x.max_frame();
                let (rx, tx) = x.into_parts();
                Ok(NetDev {
                    rx: Rx::Xsk(rx),
                    tx: NetTx::Xsk(tx),
                    max_frame,
                    describe,
                    report_on_drop: report,
                })
            }
        }
    }

    /// What was opened, for devices worth a line in the log (AF_XDP).
    pub fn describe(&self) -> Option<&str> {
        self.describe.as_deref()
    }

    /// "ens4 queue 2" for an AF_XDP device, from what it opened.
    fn queue_name(&self) -> &str {
        let d = self.describe.as_deref().unwrap_or("");
        let d = d.strip_prefix("xsk: ").unwrap_or(d);
        d.split(',').next().unwrap_or("")
    }

    /// The AF_XDP counters (empty for a TAP device).
    pub fn counters(&self) -> Vec<(&'static str, u64)> {
        match (&self.rx, &self.tx) {
            (Rx::Xsk(r), NetTx::Xsk(t)) => xsk::report(r, t),
            _ => Vec::new(),
        }
    }
}

impl AsRawFd for NetDev {
    fn as_raw_fd(&self) -> RawFd {
        match &self.rx {
            Rx::Tap(t) => t.as_raw_fd(),
            Rx::Xsk(x) => x.as_raw_fd(),
        }
    }
}

impl Device for NetDev {
    type Tx = NetTx;

    fn max_frame(&self) -> usize {
        self.max_frame
    }

    fn recv(
        &mut self,
        budget: usize,
        rx: &mut dyn FnMut(&[u8], &mut NetTx),
    ) -> io::Result<usize> {
        let tx = &mut self.tx;
        match &mut self.rx {
            Rx::Tap(t) => t.recv(budget, &mut |f, _| rx(f, tx)),
            Rx::Xsk(x) => x.recv_with(budget, tx, rx),
        }
    }

    fn tx(&mut self) -> &mut NetTx {
        &mut self.tx
    }

    fn flush(&mut self) -> io::Result<usize> {
        match (&mut self.rx, &mut self.tx) {
            (Rx::Tap(t), NetTx::Queue(q)) => {
                // The TAP writes its own queue: lend it ours for the call.
                std::mem::swap(t.tx(), q);
                let r = t.flush();
                std::mem::swap(t.tx(), q);
                r
            }
            (_, NetTx::Xsk(x)) => x.flush(),
            (Rx::Xsk(_), NetTx::Queue(_)) => {
                Err(io::Error::other("NetDev: AF_XDP without its TX half"))
            }
        }
    }
}

impl Drop for NetDev {
    fn drop(&mut self) {
        if !self.report_on_drop {
            return;
        }
        // One print!, so that several stacks' reports do not interleave.
        let mut o = format!("xsk counters ({}):\n", self.queue_name());
        for (name, v) in self.counters() {
            if v != 0 {
                o.push_str(&format!("  {name:<28}{v:>10}\n"));
            }
        }
        print!("{o}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_strings() {
        let p = |s: &str| s.parse::<DevSpec>();
        assert_eq!(p("tap0"), Ok(DevSpec::Tap("tap0".into())));
        assert_eq!(p("tap:tap1"), Ok(DevSpec::Tap("tap1".into())));
        let x = |queue, mode| DevSpec::Xsk {
            iface: "ens4".into(),
            queue,
            mode,
        };
        assert_eq!(p("xsk:ens4:0"), Ok(x(0, XskMode::ZeroCopy)));
        assert_eq!(p("xsk:ens4:1:zc"), Ok(x(1, XskMode::ZeroCopy)));
        assert_eq!(p("xsk:ens4:0:copy"), Ok(x(0, XskMode::Copy)));
        for s in ["", "xsk:ens4", "xsk:ens4:q", "xsk:ens4:0:fast", "a:b"] {
            assert!(p(s).is_err(), "{s:?}");
        }
    }
}
