//! Sockets as the stack keeps them: tables of plain structs, reached
//! through small copyable handles. A handle is an index plus a generation
//! count, so a handle kept after `close` cannot reach the socket that
//! later takes its slot. Part II adds a table of TCP sockets the same way
//! (`TcpHandle` into a `Slab<TcpSocket>`, tcp/tcb.rs).

use std::collections::VecDeque;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Handles order by slot index (chapter 16's poll walks them in order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Handle {
    index: u32,
    generation: u32,
}

#[derive(Debug)]
struct Slot<T> {
    generation: u32,
    value: Option<T>,
}

/// A fixed-capacity table of `T`, addressed by [`Handle`]. Free slots
/// are kept on a list and the live ones counted, so `insert` and `len`
/// cost the same with ten sockets or fifty thousand (chapter 16).
#[derive(Debug)]
pub struct Slab<T> {
    slots: Vec<Slot<T>>,
    free: Vec<u32>,
    live: usize,
    max: usize,
}

impl<T> Slab<T> {
    pub fn new(max: usize) -> Slab<T> {
        Slab {
            slots: Vec::new(),
            free: Vec::new(),
            live: 0,
            max,
        }
    }

    pub fn insert(&mut self, value: T) -> Option<Handle> {
        if let Some(i) = self.free.pop()
            && let Some(s) = self.slots.get_mut(i as usize)
        {
            s.value = Some(value);
            self.live += 1;
            return Some(Handle {
                index: i,
                generation: s.generation,
            });
        }
        if self.slots.len() >= self.max {
            return None;
        }
        self.live += 1;
        self.slots.push(Slot {
            generation: 0,
            value: Some(value),
        });
        Some(Handle {
            index: (self.slots.len() - 1) as u32,
            generation: 0,
        })
    }

    fn slot(&self, h: Handle) -> Option<&Slot<T>> {
        self.slots
            .get(h.index as usize)
            .filter(|s| s.generation == h.generation)
    }

    pub fn get(&self, h: Handle) -> Option<&T> {
        self.slot(h)?.value.as_ref()
    }

    pub fn get_mut(&mut self, h: Handle) -> Option<&mut T> {
        let s = self.slots.get_mut(h.index as usize)?;
        if s.generation != h.generation {
            return None;
        }
        s.value.as_mut()
    }

    pub fn remove(&mut self, h: Handle) -> Option<T> {
        let s = self.slots.get_mut(h.index as usize)?;
        if s.generation != h.generation {
            return None;
        }
        let v = s.value.take()?;
        s.generation = s.generation.wrapping_add(1);
        self.free.push(h.index);
        self.live -= 1;
        Some(v)
    }

    pub fn iter(&self) -> impl Iterator<Item = (Handle, &T)> {
        self.slots.iter().enumerate().filter_map(|(i, s)| {
            let h = Handle {
                index: i as u32,
                generation: s.generation,
            };
            s.value.as_ref().map(|v| (h, v))
        })
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (Handle, &mut T)> {
        self.slots.iter_mut().enumerate().filter_map(|(i, s)| {
            let h = Handle {
                index: i as u32,
                generation: s.generation,
            };
            s.value.as_mut().map(|v| (h, v))
        })
    }

    pub fn len(&self) -> usize {
        self.live
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A UDP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpHandle(pub(crate) Handle);

/// An ICMP echo socket: sends echo requests with its own identifier and
/// receives the replies and errors that match it (like Linux's
/// `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IcmpHandle(pub(crate) Handle);

/// A TCP socket: a listener or a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpHandle(pub(crate) Handle);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Nothing to receive yet; try again after the next `poll`.
    WouldBlock,
    /// The handle is closed (or never was open).
    BadHandle,
    AddrInUse,
    NoFreePort,
    TooManySockets,
    /// The socket's send queue is full.
    QueueFull,
    /// Bigger than a datagram can be, or than the MTU when fragmenting
    /// is switched off.
    TooBig,
    /// No route to the destination.
    NoRoute,
    /// An ICMP Destination Unreachable came back for something this
    /// socket sent; `code` is the ICMP code (3: port unreachable).
    Unreachable {
        from: Ipv4Addr,
        code: u8,
    },
    /// An ICMP Time Exceeded came back (code 0: TTL, 1: reassembly).
    TimeExceeded {
        from: Ipv4Addr,
        code: u8,
    },
    /// TCP: the peer answered our SYN with a RST (ECONNREFUSED).
    ConnectionRefused,
    /// TCP: the peer reset the connection (ECONNRESET).
    ConnectionReset,
    /// TCP: retransmissions went unanswered (ETIMEDOUT).
    TimedOut,
    /// TCP: a data call on a listening socket (ENOTCONN).
    NotConnected,
    /// TCP: sending after shutdown, or on a connection that ended
    /// (EPIPE).
    Closed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::WouldBlock => write!(f, "nothing to receive"),
            Error::BadHandle => write!(f, "socket is closed"),
            Error::AddrInUse => write!(f, "port in use"),
            Error::NoFreePort => write!(f, "no free port"),
            Error::TooManySockets => write!(f, "too many sockets"),
            Error::QueueFull => write!(f, "send queue full"),
            Error::TooBig => write!(f, "datagram too big"),
            Error::NoRoute => write!(f, "no route to host"),
            Error::Unreachable { from, code } => {
                let what = match *code {
                    0 => "net",
                    1 => "host",
                    2 => "protocol",
                    3 => "port",
                    4 => "fragmentation needed:",
                    _ => "destination",
                };
                write!(f, "{what} unreachable (from {from})")
            }
            Error::TimeExceeded { from, code: 1 } => {
                write!(f, "reassembly time exceeded (from {from})")
            }
            Error::TimeExceeded { from, .. } => {
                write!(f, "time to live exceeded (from {from})")
            }
            Error::ConnectionRefused => write!(f, "connection refused"),
            Error::ConnectionReset => write!(f, "connection reset by peer"),
            Error::TimedOut => write!(f, "connection timed out"),
            Error::NotConnected => write!(f, "not connected"),
            Error::Closed => write!(f, "connection closed"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug)]
pub(crate) struct UdpSocket {
    pub port: u16,
    pub rx: VecDeque<(SocketAddrV4, Vec<u8>)>,
    pub tx: VecDeque<(SocketAddrV4, Vec<u8>)>,
    pub errors: VecDeque<Error>,
}

/// What an echo socket receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcmpEvent {
    EchoReply {
        from: Ipv4Addr,
        seq: u16,
        /// TTL of the reply's IP header.
        ttl: u8,
        data: Vec<u8>,
    },
    /// An ICMP error quoting one of our echo requests.
    Error {
        from: Ipv4Addr,
        seq: u16,
        error: Error,
    },
}

#[derive(Debug)]
pub(crate) struct EchoOut {
    pub to: Ipv4Addr,
    pub seq: u16,
    pub ttl: u8,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct IcmpSocket {
    pub ident: u16,
    pub rx: VecDeque<IcmpEvent>,
    pub tx: VecDeque<EchoOut>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_handles_miss() {
        let mut s = Slab::new(2);
        let a = s.insert("a").unwrap();
        let b = s.insert("b").unwrap();
        assert!(s.insert("c").is_none(), "full");
        assert_eq!(s.remove(a), Some("a"));
        let c = s.insert("c").unwrap();
        assert_eq!(s.get(a), None, "old handle, same slot");
        assert_eq!(s.get(c), Some(&"c"));
        assert_eq!(s.get_mut(b).map(|v| *v), Some("b"));
        assert_eq!(s.remove(a), None);
        assert_eq!(s.iter().count(), 2);
        assert_eq!(s.len(), 2);
    }
}
