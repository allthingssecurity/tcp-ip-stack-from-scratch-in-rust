//! The Linux kernel's stack as a script target. The script's peer lives
//! on our side of tap0 (10.0.0.2, rnet's usual place): its segments are
//! written into the TAP device and the kernel's answers read from it.
//! The application half uses ordinary sockets on 10.0.0.1. Time is real
//! here, so every expected time has the script's tolerance of slack.

use rnet::dev::{Device, Tap, wait_readable};
use rnet::sim::script::{Call, PEER_IP, STACK_IP, Target, pattern};
use rnet::time::{Duration, Instant};
use rnet::{Tx, buf::FrameQueue};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::mpsc;

/// Refuses to run when the kernel's switches differ from the script's.
pub fn check_sysctls(want: &[(String, String)]) -> Result<(), String> {
    for (k, v) in want {
        let path = format!("/proc/sys/{}", k.replace('.', "/"));
        let have = std::fs::read_to_string(&path)
            .map_err(|e| format!("{path}: {e}"))?;
        if have.trim() != v {
            return Err(format!(
                "{k} is {}, the script needs {v} (sudo sysctl -w {k}={v})",
                have.trim()
            ));
        }
    }
    Ok(())
}

pub struct LinuxTarget {
    tap: Tap,
    start: std::time::Instant,
    rx: VecDeque<(Instant, Vec<u8>)>,
    listener: Option<TcpListener>,
    conn: Option<TcpStream>,
    connecting: Option<mpsc::Receiver<io::Result<TcpStream>>>,
    kernel: String,
}

impl LinuxTarget {
    pub fn open(tap: &str) -> io::Result<LinuxTarget> {
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default();
        Ok(LinuxTarget {
            tap: Tap::open(tap, 1500)?,
            start: std::time::Instant::now(),
            rx: VecDeque::new(),
            listener: None,
            conn: None,
            connecting: None,
            kernel: kernel.trim().to_string(),
        })
    }

    fn clock(&self) -> Instant {
        Instant::from_micros(self.start.elapsed().as_micros() as u64)
    }

    /// Reads every frame the kernel has written, stamped as it is read.
    fn pump(&mut self) {
        let start = self.start;
        let mut got = Vec::new();
        let _ = self.tap.recv(256, &mut |f: &[u8], _: &mut FrameQueue| {
            let t = Instant::from_micros(start.elapsed().as_micros() as u64);
            got.push((t, f.to_vec()));
        });
        self.rx.extend(got);
    }

    /// Sleeps at most `d`, waking for frames (and stamping them).
    fn nap(&mut self, d: Duration) {
        let _ = wait_readable(self.tap.as_raw_fd(), Some(d));
        self.pump();
    }

    fn stream(&mut self, until: Instant) -> Result<&mut TcpStream, String> {
        while self.conn.is_none() {
            let Some(rx) = &self.connecting else {
                return Err("no connection".into());
            };
            match rx.try_recv() {
                Ok(Ok(s)) => {
                    s.set_nonblocking(true).map_err(|e| e.to_string())?;
                    self.conn = Some(s);
                    self.connecting = None;
                }
                Ok(Err(e)) => return Err(format!("connect: {e}")),
                Err(_) if self.clock() < until => {
                    self.nap(Duration::from_millis(1))
                }
                Err(_) => return Err("connect has not finished".into()),
            }
        }
        self.conn.as_mut().ok_or("no connection".into())
    }
}

impl Target for LinuxTarget {
    fn name(&self) -> String {
        format!("linux {}", self.kernel)
    }

    fn now(&mut self) -> Instant {
        self.clock()
    }

    fn send(&mut self, frame: &[u8]) {
        if let Some(b) = self.tap.tx().alloc(frame.len()) {
            b.copy_from_slice(frame);
        }
        let _ = self.tap.flush();
    }

    fn recv(&mut self, until: Instant) -> Option<(Instant, Vec<u8>)> {
        loop {
            self.pump();
            if let Some(f) = self.rx.pop_front() {
                return Some(f);
            }
            let now = self.clock();
            if now >= until {
                return None;
            }
            self.nap(until - now);
        }
    }

    fn call(&mut self, c: &Call, until: Instant) -> Result<String, String> {
        let e = |e: io::Error| e.to_string();
        match *c {
            Call::Listen(p) => {
                let l = TcpListener::bind((STACK_IP, p)).map_err(e)?;
                l.set_nonblocking(true).map_err(e)?;
                self.listener = Some(l);
            }
            Call::Accept => loop {
                let l =
                    self.listener.as_ref().ok_or("accept without listen")?;
                match l.accept() {
                    Ok((s, _)) => {
                        s.set_nonblocking(true).map_err(e)?;
                        self.conn = Some(s);
                        break;
                    }
                    Err(x) if x.kind() == io::ErrorKind::WouldBlock => {
                        if self.clock() >= until {
                            return Err("nothing to accept".into());
                        }
                        self.nap(Duration::from_millis(1));
                    }
                    Err(x) => return Err(e(x)),
                }
            },
            Call::Connect(p) => {
                // connect(2) blocks until the script has answered the
                // SYN, so it runs on a thread of its own.
                let to = SocketAddr::V4(SocketAddrV4::new(PEER_IP, p));
                let (tx, rx) = mpsc::channel();
                std::thread::spawn(move || {
                    let r = TcpStream::connect_timeout(
                        &to,
                        std::time::Duration::from_secs(10),
                    );
                    let _ = tx.send(r);
                });
                self.connecting = Some(rx);
            }
            Call::Write(n) => {
                let s = self.stream(until)?;
                let data = pattern(n);
                let mut done = 0;
                while done < n {
                    match s.write(&data[done..]) {
                        Ok(k) => done += k,
                        Err(x) if x.kind() == io::ErrorKind::WouldBlock => {
                            return Err(format!("wrote {done} of {n}"));
                        }
                        Err(x) => return Err(e(x)),
                    }
                }
                return Ok(format!("{n}"));
            }
            Call::Read(n) => {
                let mut buf = vec![0u8; n];
                let mut got = 0;
                while got < n {
                    let s = self.stream(until)?;
                    match s.read(&mut buf[got..]) {
                        Ok(0) => break,
                        Ok(k) => got += k,
                        Err(x) if x.kind() == io::ErrorKind::WouldBlock => {
                            if self.clock() >= until {
                                break;
                            }
                            self.nap(Duration::from_millis(1));
                        }
                        Err(x) => return Err(e(x)),
                    }
                }
                if got != n {
                    return Err(format!("read {got} of {n}"));
                }
                return Ok(format!("{n}"));
            }
            Call::Shutdown => {
                self.stream(until)?.shutdown(Shutdown::Write).map_err(e)?
            }
            Call::Close => {
                self.stream(until)?;
                self.conn = None;
            }
            Call::Nodelay => {
                self.stream(until)?.set_nodelay(true).map_err(e)?
            }
        }
        Ok("ok".into())
    }
}
