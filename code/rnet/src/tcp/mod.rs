//! TCP (RFC 9293), Part II of the book.
//!
//! - `seq`: sequence numbers and their modular comparisons (chapter 7);
//! - `segment`: the header and its options, parsed without panicking;
//! - `state`: the states of RFC 9293 Figure 5;
//! - `isn`: initial sequence numbers, `M + F(4-tuple, key)` (chapter 7);
//! - `tcb`: one connection, `TcpSocket`, and its state machine;
//! - `send`, `recv`: its buffers, the transmission records and the
//!   reassembly queue (chapter 8);
//! - `rto`: RFC 6298's estimator and backoff (chapter 8);
//! - `cc`: congestion control: the trait, Reno, NewReno and CUBIC
//!   (chapter 11);
//! - `sack`: the SACK scoreboard and the blocks a receiver reports
//!   (chapter 12);
//! - `cookie`: SYN cookies (chapter 17);
//! - `timewait`: TIME-WAIT in a compact table of its own (chapter 16).
//!
//! The stack's half (demultiplexing, the socket calls, sending) is in
//! stack/tcp.rs.

pub mod cc;
pub mod cookie;
pub mod isn;
pub mod recv;
pub mod rto;
pub mod sack;
pub mod segment;
pub mod send;
pub mod seq;
pub mod state;
pub mod tcb;
pub mod timewait;

pub use cc::CcAlgo;
pub use cookie::SynCookies;
pub use seq::Seq;
pub use state::State;
pub use tcb::{Counters, Inject, TcpInfo, TcpSocket};

use crate::rng::Rng;
use crate::socket::{Handle, Slab};
use crate::time::Instant;
use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddrV4;

/// A connection's name: (local, remote).
pub(crate) type FourTuple = (SocketAddrV4, SocketAddrV4);

/// The stack's TCP tables.
#[derive(Debug)]
pub(crate) struct Tcp {
    pub sockets: Slab<TcpSocket>,
    /// Connections (and half-open ones) by their addresses.
    pub conns: HashMap<FourTuple, Handle>,
    /// Listening sockets by local port.
    pub listeners: HashMap<u16, Handle>,
    /// Connections each listener has that nobody has accepted yet,
    /// half-open or established (its backlog counts them).
    pub children: HashMap<Handle, usize>,
    pub isn: isn::IsnGen,
    /// The SYN cookie keys (chapter 17).
    pub cookies: cookie::CookieJar,
    /// Ephemeral ports. A generator of its own, like the ISN key, so TCP
    /// does not change the UDP ports a seed gives.
    pub ports: Rng,
    /// The time of the last receive or poll: the socket calls take no
    /// time argument, and the few that need one (close) use this.
    pub now: Instant,
    /// Reused for each outgoing segment's data.
    pub scratch: Vec<u8>,
    /// Chapter 16: the sockets the next poll must visit (something to
    /// send, a state change to report, an ISS to choose), in the order
    /// they became ready, each once (`TcpSocket::queued`); and an index
    /// of deadlines, one per socket and never later than its next timer,
    /// so that a poll touches only these and `poll_at` reads the first
    /// deadline instead of asking every socket.
    pub ready: Vec<Handle>,
    pub timers: BTreeSet<(Instant, Handle)>,
    /// Reused by each poll for its list of sockets to visit.
    pub visit: Vec<Handle>,
    /// Connections in TIME-WAIT (tcp/timewait.rs), their deadlines, and
    /// how many of them use each local port (for the port choice).
    pub tw: HashMap<FourTuple, timewait::TimeWait>,
    pub tw_queue: BTreeSet<(Instant, FourTuple)>,
    pub tw_ports: HashMap<u16, u32>,
    /// What the scheduling costs, for tests/sched.rs: calls of
    /// `tcp_schedule`, operations on the timer index, on the ready set.
    pub sched_ops: [u64; 3],
}

impl Tcp {
    pub fn new(cfg: &crate::config::Config) -> Tcp {
        Tcp {
            sockets: Slab::new(cfg.tcp.max_sockets),
            conns: HashMap::new(),
            listeners: HashMap::new(),
            children: HashMap::new(),
            isn: isn::IsnGen::new(cfg.seed, cfg.tcp.isn),
            cookies: cookie::CookieJar::new(cfg.seed),
            ports: Rng::new(cfg.seed ^ 0x7463_705f_706f_7274), // "tcp_port"
            now: Instant::ZERO,
            scratch: Vec::with_capacity(65536),
            ready: Vec::new(),
            timers: BTreeSet::new(),
            visit: Vec::new(),
            tw: HashMap::new(),
            tw_queue: BTreeSet::new(),
            tw_ports: HashMap::new(),
            sched_ops: [0; 3],
        }
    }
}
