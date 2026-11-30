//! TCP sockets as futures. Each one is a non-blocking socket call that is
//! tried first and, on `WouldBlock`, leaves the task's waker with the
//! socket; the executor wakes it when the stack reports an event for that
//! socket. Trying before waiting is what makes a lost wakeup impossible:
//! an event that came before the task looked is seen by the call itself.

use super::Net;
use crate::socket::{Error, TcpHandle};
use crate::tcp::{State, TcpInfo};
use std::future::poll_fn;
use std::net::SocketAddrV4;

/// A listening socket. Dropping it closes it (and resets the connections
/// still waiting to be accepted).
#[derive(Debug)]
pub struct TcpListener {
    net: Net,
    h: TcpHandle,
}

/// A connection. Dropping it closes it: the stack sends what is queued
/// and a FIN, then finishes the close on its own.
#[derive(Debug)]
pub struct TcpStream {
    net: Net,
    h: TcpHandle,
}

impl Net {
    /// Listens on `port` (see `Stack::tcp_listen`).
    pub fn listen(
        &self,
        port: u16,
        backlog: usize,
    ) -> Result<TcpListener, Error> {
        let h = self.with_stack(|s| s.tcp_listen(port, backlog))?;
        Ok(TcpListener {
            net: self.clone(),
            h,
        })
    }

    /// Connects to `remote` from an ephemeral port; ready when the
    /// handshake has finished.
    pub async fn connect(
        &self,
        remote: SocketAddrV4,
    ) -> Result<TcpStream, Error> {
        let s = self.start_connect(remote)?;
        s.established().await?;
        Ok(s)
    }

    /// The first half of `connect`: the SYN goes out in this turn, and
    /// the stream exists (with its local port) before the handshake is
    /// done. Dropping it (an error, or a cancelled wait) closes the
    /// half-open connection.
    pub fn start_connect(
        &self,
        remote: SocketAddrV4,
    ) -> Result<TcpStream, Error> {
        let h = self.with_stack(|s| s.tcp_connect(0, remote))?;
        Ok(TcpStream {
            net: self.clone(),
            h,
        })
    }
}

impl TcpListener {
    /// The next established connection.
    pub async fn accept(&self) -> Result<TcpStream, Error> {
        let l = self.h;
        let h =
            poll_fn(|cx| self.net.poll_io(l, cx, |s| s.tcp_accept(l))).await?;
        Ok(TcpStream {
            net: self.net.clone(),
            h,
        })
    }

    pub fn handle(&self) -> TcpHandle {
        self.h
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        self.net.release(self.h);
    }
}

impl TcpStream {
    /// Waits until the handshake of `start_connect` has finished.
    pub async fn established(&self) -> Result<(), Error> {
        let h = self.h;
        poll_fn(|cx| {
            self.net.poll_io(h, cx, |st| match st.tcp_state(h)? {
                State::SynSent | State::SynReceived => Err(Error::WouldBlock),
                State::Closed => Err(st.tcp_error(h)?.unwrap_or(Error::Closed)),
                _ => Ok(()),
            })
        })
        .await
    }

    /// Reads what has arrived, at most `buf.len()` bytes, waiting until
    /// something has. `Ok(0)`: the peer closed its side.
    pub async fn read(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let h = self.h;
        poll_fn(|cx| self.net.poll_io(h, cx, |s| s.tcp_recv(h, buf))).await
    }

    /// Queues as much of `data` as the send buffer takes, waiting until it
    /// takes at least one byte.
    pub async fn write(&self, data: &[u8]) -> Result<usize, Error> {
        let h = self.h;
        poll_fn(|cx| self.net.poll_io(h, cx, |s| s.tcp_send(h, data))).await
    }

    /// Queues all of `data`, waiting for room as often as it takes.
    pub async fn write_all(&self, mut data: &[u8]) -> Result<(), Error> {
        while !data.is_empty() {
            let n = self.write(data).await?;
            data = &data[n..];
        }
        Ok(())
    }

    /// No more data from us: a FIN follows what is queued. Reading goes
    /// on until the peer closes too.
    pub fn shutdown(&self) -> Result<(), Error> {
        self.net.with_stack(|s| s.tcp_shutdown(self.h))
    }

    /// Shuts down and waits until the peer has acknowledged everything,
    /// our FIN included, then closes. An error means the connection was
    /// reset or timed out first, so the peer may not have it all.
    pub async fn close(self) -> Result<(), Error> {
        self.shutdown()?;
        let h = self.h;
        poll_fn(|cx| {
            self.net.poll_io(h, cx, |s| {
                if let Some(e) = s.tcp_error(h)? {
                    return Err(e);
                }
                match s.tcp_state(h)? {
                    State::FinWait2 | State::TimeWait | State::Closed => Ok(()),
                    _ => Err(Error::WouldBlock),
                }
            })
        })
        .await
        // `self` is dropped here, which lets go of the handle.
    }

    pub fn handle(&self) -> TcpHandle {
        self.h
    }

    pub fn info(&self) -> Result<TcpInfo, Error> {
        self.net.with_stack(|s| s.tcp_info(self.h))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        self.net.release(self.h);
    }
}
