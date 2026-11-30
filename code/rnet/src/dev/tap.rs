//! A TAP device: a virtual Ethernet link between the kernel and us. The
//! kernel's side is an ordinary interface (tap0, 10.0.0.1); our side is
//! a file descriptor where one read(2) returns one frame and one write(2)
//! sends one. Create the device first, owned by you, so that rnet needs no
//! root: `sh tap-up.sh` (chapter 2).

use super::Device;
use crate::buf::FrameQueue;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

// From <linux/if_tun.h>. IFF_NO_PI: frames come without the 4-byte
// packet-information header, so byte 0 is the destination MAC.
const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca; // _IOW('T', 202, int)

/// Frames the transmit queue holds between flushes.
const TX_SLOTS: usize = 256;
/// Big enough for any frame the kernel could hand us, so a read never
/// truncates one (the device's MTU is usually 1500).
const RX_BUF: usize = 65536 + 14;

#[derive(Debug)]
pub struct Tap {
    file: File,
    name: String,
    max_frame: usize,
    rx_buf: Vec<u8>,
    tx: FrameQueue,
}

impl Tap {
    /// Attaches to the TAP device `name`, for frames of up to `mtu` bytes
    /// of IP.
    pub fn open(name: &str, mtu: usize) -> io::Result<Tap> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")?;
        // SAFETY: ifreq is plain data, so all zero bytes is a valid value.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        let max = libc::IFNAMSIZ - 1; // keep the terminating NUL
        for (d, s) in req.ifr_name.iter_mut().zip(name.bytes().take(max)) {
            *d = s as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = IFF_TAP | IFF_NO_PI;
        // SAFETY: the fd is open, and req is a valid ifreq that lives
        // until ioctl returns; TUNSETIFF reads and writes only that struct.
        let rc =
            unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            let hint = match e.raw_os_error() {
                Some(libc::EPERM) => {
                    ": create it, owned by you, with tap-up.sh"
                }
                Some(libc::EBUSY) => ": another process is attached to it",
                _ => "",
            };
            return Err(io::Error::new(e.kind(), format!("{name}: {e}{hint}")));
        }
        let max_frame = mtu + crate::eth::HEADER_LEN;
        Ok(Tap {
            file,
            name: name.to_string(),
            max_frame,
            rx_buf: vec![0; RX_BUF],
            tx: FrameQueue::new(TX_SLOTS, max_frame.max(crate::eth::MIN_FRAME)),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl AsRawFd for Tap {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

impl Device for Tap {
    type Tx = FrameQueue;

    fn max_frame(&self) -> usize {
        self.max_frame
    }

    fn recv(
        &mut self,
        budget: usize,
        rx: &mut dyn FnMut(&[u8], &mut FrameQueue),
    ) -> io::Result<usize> {
        let mut n = 0;
        while n < budget {
            match self.file.read(&mut self.rx_buf) {
                Ok(len) => {
                    n += 1;
                    rx(&self.rx_buf[..len], &mut self.tx);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }

    fn tx(&mut self) -> &mut FrameQueue {
        &mut self.tx
    }

    fn flush(&mut self) -> io::Result<usize> {
        let mut sent = 0;
        while let Some(f) = self.tx.front() {
            match self.file.write(f) {
                Ok(_) => {
                    self.tx.pop_front();
                    sent += 1;
                }
                // The kernel's queue for the device is full: try later.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(sent)
    }
}
