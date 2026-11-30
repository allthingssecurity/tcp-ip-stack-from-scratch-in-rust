//! One connection: the transmission control block (TCB) of RFC 9293
//! 3.3.1, and what happens to it when a segment arrives (3.10.7), when a
//! timer fires (3.10.8) and when the stack asks what to send next.
//!
//! A `TcpSocket` never touches the stack: segments come in as a parsed
//! header and a slice, segments go out as a header and bytes written into
//! a buffer the caller owns, and the time is passed in. stack/tcp.rs does
//! the demultiplexing and the sending.

use super::cc::{self, Ack, CongestionControl};
use super::cookie;
use super::isn::siphash24;
use super::recv::RecvBuf;
use super::rto::RttEstimator;
use super::sack::{self, Reported, Scoreboard};
use super::segment::{ACK, FIN, Header, Options, PSH, RST, SYN};
use super::send::{SendBuf, Sent};
use super::timewait::{TimeWait, TwStamps};
use super::{Seq, State};
use crate::config::{Config, TcpConfig};
use crate::rng::Rng;
use crate::socket::{Error, Handle};
use crate::stats::Stats;
use crate::time::{Duration, Instant, earliest};
use std::collections::VecDeque;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

/// RFC 9293 3.7.1 (MUST-15): the send MSS when the peer sends no option.
pub const DEFAULT_MSS: u32 = 536;
/// The smallest send MSS we accept from a peer's option, so that nobody
/// can make us cut our data into one-byte segments.
pub const MIN_MSS: u32 = 64;
/// RFC 6298 5.7: the RTO data starts with after a SYN timed out.
pub const RTO_AFTER_SYN_TIMEOUT: Duration = Duration::from_secs(3);
/// Bytes the timestamp option takes in every segment (RFC 7323 3.2, in
/// Linux's layout: two NOPs and the 10-byte option).
pub const TS_LEN: u32 = 12;
/// RFC 7323 5.5: a TS.Recent older than this is no longer trusted.
pub const PAWS_IDLE: Duration = Duration::from_secs(24 * 24 * 3600);
/// RFC 7323 2.3: the largest window scale shift (a 1 GiB window).
pub const MAX_WSCALE: u8 = 14;

/// Why the stack asks for output. After a segment arrives, ACKs that may
/// wait (one in-order segment) wait until the end of the batch: the poll
/// that follows sends them, together with any answer the application
/// produced in between (RFC 9293 MUST-59 asks a receiver to process a
/// queue of segments before acknowledging).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Receive,
    Poll,
}

/// Counters for one connection, like the ones `ss -ti` prints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub segs_in: u64,
    pub segs_out: u64,
    pub data_segs_out: u64,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub retransmits: u64,
    pub timeouts: u64,
    pub fast_retransmits: u64,
    pub dup_acks_in: u64,
    /// Retransmissions found lost (SACKed data sent after them arrived).
    pub lost_retransmits: u64,
    pub challenge_acks: u64,
}

/// A segment the application asked to send as it stands (chapter 7's
/// blind-attack experiments; chapter 18's script runner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inject {
    pub seq: Seq,
    pub ack: Seq,
    pub flags: u8,
    pub window: u16,
    pub data: Vec<u8>,
}

/// One connection's state as the application sees it (`tcp_info`).
#[derive(Debug, Clone)]
pub struct TcpInfo {
    pub state: State,
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub iss: Seq,
    pub irs: Seq,
    pub snd_una: Seq,
    pub snd_nxt: Seq,
    pub snd_wnd: u32,
    pub rcv_nxt: Seq,
    pub rcv_wnd: u32,
    pub snd_mss: u32,
    pub srtt: Option<Duration>,
    pub rttvar: Duration,
    pub rto: Duration,
    pub backoff: u32,
    pub cc: &'static str,
    pub cwnd: u32,
    pub ssthresh: u32,
    /// In fast recovery (RFC 5681 3.2, RFC 6582, RFC 6675 5).
    pub in_recovery: bool,
    /// Bytes the peer has SACKed above SND.UNA.
    pub sacked: u32,
    /// SACK and timestamps were negotiated.
    pub sack: bool,
    pub timestamps: bool,
    /// Bytes sent and not acknowledged; queued and not sent; received
    /// and not read; held out of order.
    pub unacked: u32,
    pub unsent: usize,
    pub unread: usize,
    pub out_of_order: usize,
    pub counters: Counters,
    /// Window scale shifts (the peer's, ours) when both SYNs had them.
    pub wscale: Option<(u8, u8)>,
    /// Nagle is off for this socket (`tcp_set_nodelay`).
    pub nodelay: bool,
}

impl fmt::Display for TcpInfo {
    /// One line in the spirit of `ss -tin` (times in milliseconds).
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let ms = |d: Duration| d.as_secs_f64() * 1000.0;
        let c = &self.counters;
        write!(f, "{} {} {} ", self.state, self.local, self.remote)?;
        if let Some((s, r)) = self.wscale {
            write!(f, "wscale:{s},{r} ")?;
        }
        write!(f, "rto:{:.0} backoff:{} ", ms(self.rto), self.backoff)?;
        match self.srtt {
            Some(s) => write!(f, "rtt:{:.3}/{:.3} ", ms(s), ms(self.rttvar))?,
            None => write!(f, "rtt:- ")?,
        }
        write!(
            f,
            "mss:{} snd_wnd:{} rcv_wnd:{} unacked:{} segs_out:{} \
             segs_in:{} retrans:{} timeouts:{} fast_retrans:{} \
             dupacks_in:{} challenge_acks:{}",
            self.snd_mss,
            self.snd_wnd,
            self.rcv_wnd,
            self.unacked,
            c.segs_out,
            c.segs_in,
            c.retransmits,
            c.timeouts,
            c.fast_retransmits,
            c.dup_acks_in,
            c.challenge_acks
        )?;
        // As ss prints them: the options in use, the algorithm and its
        // windows in segments.
        if self.timestamps {
            write!(f, " ts")?;
        }
        if self.sack {
            write!(f, " sack")?;
        }
        if self.counters.lost_retransmits > 0 {
            write!(f, " lost_retrans:{}", self.counters.lost_retransmits)?;
        }
        if self.cc != "none" {
            let mss = self.snd_mss.max(1);
            write!(f, " {} cwnd:{}", self.cc, self.cwnd / mss)?;
            if self.ssthresh != u32::MAX {
                write!(f, " ssthresh:{}", self.ssthresh / mss)?;
            }
        }
        Ok(())
    }
}

/// RFC 7323 7.1: a random offset per connection for TSval, so that the
/// timestamps do not tell the world how long the host has been up. Linux
/// takes it from the SipHash that makes the ISN (secure_seq.c); rnet
/// keys its own from the seed, as `IsnGen` does.
fn ts_offset(seed: u64, local: SocketAddrV4, remote: SocketAddrV4) -> u32 {
    let mut r = Rng::new(seed ^ 0x7473_5f6f_6666_7365); // "ts_offse"
    let key = [r.next_u64(), r.next_u64()];
    let mut b = [0u8; 12];
    b[..4].copy_from_slice(&local.ip().octets());
    b[4..8].copy_from_slice(&remote.ip().octets());
    b[8..10].copy_from_slice(&local.port().to_be_bytes());
    b[10..].copy_from_slice(&remote.port().to_be_bytes());
    siphash24(key, &b) as u32
}

/// `a` before `b` in the modular 32-bit space of timestamps (RFC 7323
/// 5.2), the comparison sequence numbers use.
fn ts_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[derive(Debug)]
pub struct TcpSocket {
    pub(crate) state: State,
    pub(crate) local: SocketAddrV4,
    pub(crate) remote: SocketAddrV4,
    /// The application holds a handle to this socket. A socket nobody
    /// holds is freed as soon as it reaches CLOSED.
    pub(crate) owned: bool,
    /// The application closed it (`release`): what still arrives is
    /// thrown away. A connection waiting for `accept` is not owned yet,
    /// but its data must be kept.
    released: bool,
    /// For a connection that came in through a listener: the listener,
    /// until the application accepts it.
    pub(crate) parent: Option<Handle>,
    /// The deadline the stack's timer index holds for this socket, so
    /// that it can find and move it: never later than its next timer
    /// (chapter 16).
    pub(crate) sched: Option<Instant>,
    /// In the stack's ready queue (chapter 16).
    pub(crate) queued: bool,
    /// Opened by connect (it may still pass through SYN-RECEIVED, in a
    /// simultaneous open).
    active: bool,
    // A listener's queue of established connections not yet accepted.
    pub(crate) backlog: usize,
    pub(crate) accept_queue: VecDeque<Handle>,
    /// A listener: when it last answered a SYN with a cookie. ACKs that
    /// may carry one are checked for two minutes after (Linux's
    /// tcp_synq_no_recent_overflow).
    pub(crate) last_cookie: Option<Instant>,

    // Send sequence variables (RFC 9293 3.3.1, Figure 3).
    iss: Seq,
    iss_chosen: bool,
    snd_una: Seq,
    snd_nxt: Seq,
    snd_wnd: u32,
    snd_wl1: Seq,
    snd_wl2: Seq,
    /// The largest window the peer has offered (RFC 5961 5.2).
    max_snd_wnd: u32,
    snd_mss: u32,
    tx: SendBuf,
    /// The application has finished sending: FIN follows the data.
    fin_queued: bool,
    /// Sequence number of our FIN, once sent.
    fin_seq: Option<Seq>,

    // Receive sequence variables (Figure 4).
    irs: Seq,
    rcv_nxt: Seq,
    rx: RecvBuf,
    /// The peer's FIN arrived ahead of data still missing.
    fin_at: Option<Seq>,
    fin_received: bool,
    /// The MSS we advertise: what fits in our MTU.
    our_mss: u16,
    /// RCV.NXT + RCV.WND as last advertised: the window's right edge.
    adv_edge: Seq,

    // Flow control (chapter 9).
    /// Window scale shifts (RFC 7323 2): what we offer in our SYN; the
    /// shift we apply to our windows and the one the peer applies to
    /// its own, both 0 unless both SYNs carried the option.
    ws_offer: Option<u8>,
    ws_ok: bool,
    rcv_wscale: u8,
    snd_wscale: u8,
    /// Nagle off for this socket (TCP_NODELAY), and the end of the last
    /// short segment sent (Minshall's variant: one short one in flight).
    nodelay: bool,
    snd_sml: Seq,
    sws: bool,
    /// The largest segment the peer has sent us.
    rcv_mss_seen: u32,
    /// Delayed ACK (RFC 9293 3.8.6.3): the timer's length, whether an
    /// ACK is being held, until when, and bytes received since the last
    /// ACK.
    delayed_ack: Option<Duration>,
    ack_push: bool,
    ack_delayed: bool,
    ack_deadline: Option<Instant>,
    unacked_bytes: u32,
    /// The persist timer (RFC 9293 3.8.6.1, also the override timeout of
    /// sender SWS avoidance in 3.8.6.2.1): when it fires, how often it
    /// has fired without the window opening, and probes the peer has not
    /// answered.
    persist_deadline: Option<Instant>,
    persist_backoff: u32,
    persist_unanswered: u32,
    persist_due: bool,
    /// SND.NXT + 1 while a zero-window probe's byte is out: an ACK of it
    /// is valid although SND.NXT was not moved for it.
    probe_end: Option<Seq>,

    // Retransmission (RFC 6298; chapter 8).
    sent: VecDeque<Sent>,
    rtt: RttEstimator,
    rtx_deadline: Option<Instant>,
    /// Sequence space to send again before any new data: one segment
    /// after a fast retransmit, everything outstanding after a timeout.
    rtx_next: Seq,
    rtx_end: Seq,
    /// Timeouts in a row without progress (RFC 9293 3.8.3's R2 count).
    retries: u32,
    syn_timed_out: bool,
    dup_acks: u32,
    in_fast_recovery: bool,
    /// SND.NXT when the timer last fired, until SND.UNA passes it (RFC
    /// 6582 4: duplicate ACKs before then are no sign of a new loss).
    rto_recover: Option<Seq>,
    cc: Box<dyn CongestionControl>,
    /// RFC 6582's `recover`, RFC 6675's RecoveryPoint: SND.NXT when fast
    /// recovery began; an ACK of it ends recovery.
    recover: Seq,
    /// Without SACK: bytes that duplicate ACKs say have left the network
    /// (RFC 5681's window inflation, counted out of the pipe instead).
    dup_credit: u32,
    /// RFC 6675 NextSeg rule 4: the rescue retransmission may go once
    /// SND.UNA passes this.
    rescue_rxt: Option<Seq>,
    /// Retransmissions in this recovery, each with SND.NXT when it left.
    /// Once the peer SACKs data sent after one it still lacks, that
    /// retransmission was lost too: RFC 6675 cannot see it, so rnet uses
    /// the rule Linux had before RACK (tcp_mark_lost_retrans).
    rtx_sent: VecDeque<(Seq, Seq, Seq)>,
    /// Retransmissions found lost, to send again before anything else.
    rtx_again: VecDeque<(Seq, Seq)>,
    /// RTT samples from timestamps wait until SND.UNA passes this: data
    /// that waited for ARP left the host later than its TSval says.
    rtt_held: Option<Seq>,

    // SACK (RFC 2018, RFC 6675; chapter 12). Before the handshake ends,
    // `sack_ok` and `ts_ok` say what we offer; after, what both offered.
    sack_ok: bool,
    scoreboard: Scoreboard,
    reported: Reported,
    // Timestamps (RFC 7323; chapter 12).
    ts_ok: bool,
    ts_offset: u32,
    ts_recent: u32,
    /// When TS.Recent was last set (`None`: in the handshake).
    ts_recent_at: Option<Instant>,
    last_ack_sent: Seq,
    /// TSecr of the segment being processed, if it carries a valid one.
    peer_tsecr: Option<u32>,
    /// The time of the segment or poll being handled.
    clock: Instant,

    // What we owe the peer.
    ack_now: bool,
    ack_due: bool,
    unacked_segs: u32,
    pending_rst: Option<(Seq, Option<Seq>)>,
    injected: VecDeque<Inject>,
    /// RFC 5961 7: challenge ACKs sent in the current interval.
    challenge_start: Instant,
    challenge_count: u32,
    /// Linux's tcp_invalid_ratelimit: the last ACK sent for an
    /// out-of-window segment that carried nothing.
    last_oow_ack: Option<Instant>,

    /// TIME-WAIT's 2 MSL, or FIN-WAIT-2's limit for a closed socket.
    close_deadline: Option<Instant>,
    /// Why the connection ended, for the application (sticky).
    pub(crate) error: Option<Error>,
    soft_error: Option<Error>,
    pub(crate) transitions: Vec<(State, State)>,
    pub(crate) counters: Counters,
}

impl TcpSocket {
    fn new(cfg: &Config, local: SocketAddrV4, remote: SocketAddrV4) -> Self {
        let t = &cfg.tcp;
        let link_mss = cfg.mtu.saturating_sub(40).clamp(64, 65535) as u16;
        TcpSocket {
            state: State::Closed,
            local,
            remote,
            owned: true,
            released: false,
            parent: None,
            sched: None,
            queued: false,
            active: false,
            backlog: 0,
            accept_queue: VecDeque::new(),
            last_cookie: None,
            iss: Seq(0),
            iss_chosen: false,
            snd_una: Seq(0),
            snd_nxt: Seq(0),
            snd_wnd: 0,
            snd_wl1: Seq(0),
            snd_wl2: Seq(0),
            max_snd_wnd: 0,
            snd_mss: DEFAULT_MSS,
            tx: SendBuf::new(t.send_buf),
            fin_queued: false,
            fin_seq: None,
            irs: Seq(0),
            rcv_nxt: Seq(0),
            rx: RecvBuf::new(t.recv_buf),
            fin_at: None,
            fin_received: false,
            our_mss: t.mss.map_or(link_mss, |m| m.min(link_mss)),
            adv_edge: Seq(0),
            ws_offer: t.window_scale.map(|s| s.min(MAX_WSCALE)),
            ws_ok: false,
            rcv_wscale: 0,
            snd_wscale: 0,
            nodelay: !t.nagle,
            snd_sml: Seq(0),
            sws: t.sws,
            rcv_mss_seen: 0,
            delayed_ack: t.delayed_ack,
            ack_push: t.ack_push,
            ack_delayed: false,
            ack_deadline: None,
            unacked_bytes: 0,
            persist_deadline: None,
            persist_backoff: 0,
            persist_unanswered: 0,
            persist_due: false,
            probe_end: None,
            sent: VecDeque::new(),
            rtt: RttEstimator::new(t.rto_initial, t.rto_min, t.rto_max),
            rtx_deadline: None,
            rtx_next: Seq(0),
            rtx_end: Seq(0),
            retries: 0,
            syn_timed_out: false,
            dup_acks: 0,
            in_fast_recovery: false,
            rto_recover: None,
            cc: cc::new(t.cc, t.init_cwnd),
            recover: Seq(0),
            dup_credit: 0,
            rescue_rxt: None,
            rtx_sent: VecDeque::new(),
            rtx_again: VecDeque::new(),
            rtt_held: None,
            sack_ok: t.sack,
            scoreboard: Scoreboard::default(),
            reported: Reported::default(),
            ts_ok: t.timestamps,
            ts_offset: ts_offset(cfg.seed, local, remote),
            ts_recent: 0,
            ts_recent_at: None,
            last_ack_sent: Seq(0),
            peer_tsecr: None,
            clock: Instant::ZERO,
            ack_now: false,
            ack_due: false,
            unacked_segs: 0,
            pending_rst: None,
            injected: VecDeque::new(),
            challenge_start: Instant::ZERO,
            challenge_count: 0,
            last_oow_ack: None,
            close_deadline: None,
            error: None,
            soft_error: None,
            transitions: Vec::new(),
            counters: Counters::default(),
        }
    }

    /// A listening socket on `local` (passive OPEN, RFC 9293 3.10.1).
    pub(crate) fn listener(
        cfg: &Config,
        local: SocketAddrV4,
        backlog: usize,
    ) -> Self {
        let any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        let mut s = TcpSocket::new(cfg, local, any);
        s.backlog = backlog.max(1);
        s.set_state(State::Listen);
        s
    }

    /// An active OPEN: SYN-SENT, with the SYN sent by the next poll, once
    /// the stack has chosen the ISS.
    pub(crate) fn connect(
        cfg: &Config,
        local: SocketAddrV4,
        remote: SocketAddrV4,
    ) -> Self {
        let mut s = TcpSocket::new(cfg, local, remote);
        s.active = true;
        s.set_state(State::SynSent);
        s
    }

    /// A connection from a SYN that arrived on a listener (RFC 9293
    /// 3.10.7.2): SYN-RECEIVED, with a SYN-ACK to send.
    pub(crate) fn from_syn(
        cfg: &Config,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        listener: Handle,
        syn: &Header,
        iss: Seq,
    ) -> Self {
        let mut s = TcpSocket::new(cfg, local, remote);
        s.owned = false;
        s.parent = Some(listener);
        s.transitions.push((State::Listen, State::SynReceived));
        s.state = State::SynReceived;
        s.set_iss(iss);
        s.irs = syn.seq;
        s.rcv_nxt = syn.seq + 1;
        s.take_peer_options(&syn.options);
        s.take_peer_wscale(&syn.options);
        // The SYN's window is never scaled (RFC 7323 2.2).
        s.snd_wnd = u32::from(syn.window);
        s.max_snd_wnd = s.snd_wnd;
        s.snd_wl1 = syn.seq;
        s
    }

    /// The SYN-ACK that answers `syn` with a SYN cookie as its ISS
    /// (chapter 17): what a half-open connection would send, from a
    /// connection that is thrown away at once. Without timestamps there
    /// is nowhere to keep window scale and SACK permitted, so the
    /// SYN-ACK offers neither (Linux's tcp_conn_request does the same).
    pub(crate) fn cookie_syn_ack(
        cfg: &Config,
        (local, remote): (SocketAddrV4, SocketAddrV4),
        listener: Handle,
        syn: &Header,
        iss: Seq,
        now: Instant,
    ) -> Header {
        let mut syn = *syn;
        if syn.options.timestamps.is_none() || !cfg.tcp.timestamps {
            syn.options.window_scale = None;
            syn.options.sack_permitted = false;
        }
        let mut s =
            TcpSocket::from_syn(cfg, local, remote, listener, &syn, iss);
        s.clock = now;
        let mut h = s.syn_segment(now, &mut Stats::default());
        if let Some((val, ecr)) = h.options.timestamps {
            let ws = s.ws_ok.then_some(s.snd_wscale);
            h.options.timestamps =
                Some((cookie::ts_encode(val, ws, s.sack_ok), ecr));
        }
        h
    }

    /// The connection a valid cookie ACK stands for (chapter 17): in
    /// SYN-RECEIVED, as if its SYN-ACK had just gone out, with the MSS
    /// from the cookie and window scale and SACK permitted from the
    /// echoed timestamp. The ACK then goes through `input` like any
    /// other. No RTT sample comes from it: nobody noted when the SYN-ACK
    /// left (Linux's cookie requests have snt_synack = 0 too).
    pub(crate) fn from_cookie(
        cfg: &Config,
        (local, remote): (SocketAddrV4, SocketAddrV4),
        listener: Handle,
        ack: &Header,
        mss: u16,
    ) -> Self {
        let mut syn = Header {
            seq: Seq(ack.seq.0.wrapping_sub(1)),
            flags: SYN,
            window: ack.window,
            ..Header::default()
        };
        syn.options.mss = Some(mss);
        if let Some((val, ecr)) = ack.options.timestamps
            && cfg.tcp.timestamps
        {
            let (ws, sack_ok) = cookie::ts_decode(ecr);
            syn.options.timestamps = Some((val, 0));
            syn.options.window_scale = ws;
            syn.options.sack_permitted = sack_ok;
        }
        let iss = Seq(ack.ack.0.wrapping_sub(1));
        let mut s =
            TcpSocket::from_syn(cfg, local, remote, listener, &syn, iss);
        s.snd_nxt = iss + 1;
        let wnd = s.rx.window().min(65535);
        s.adv_edge = s.rcv_nxt + wnd;
        s
    }

    pub(crate) fn needs_iss(&self) -> bool {
        self.state == State::SynSent && !self.iss_chosen
    }

    pub(crate) fn set_iss(&mut self, iss: Seq) {
        self.iss = iss;
        self.iss_chosen = true;
        self.snd_una = iss;
        self.snd_nxt = iss;
        self.rtx_next = iss;
        self.rtx_end = iss;
        self.recover = iss; // RFC 6582 3.2 step 1
        self.snd_sml = iss;
        self.tx.set_start(iss + 1);
    }

    fn set_state(&mut self, to: State) {
        if to == self.state {
            return;
        }
        self.transitions.push((self.state, to));
        self.state = to;
        match to {
            State::Closed => {
                self.rtx_deadline = None;
                self.close_deadline = None;
                self.rtx_next = self.rtx_end;
                self.ack_now = false;
                self.ack_due = false;
                self.ack_deadline = None;
                self.persist_deadline = None;
            }
            State::TimeWait => {
                self.rtx_deadline = None;
                self.persist_deadline = None;
            }
            _ => {}
        }
    }

    /// The connection is over because of `e` (reset, refused, timed out).
    fn fail(&mut self, e: Error) {
        if self.error.is_none() {
            self.error = Some(e);
        }
        self.set_state(State::Closed);
    }

    /// RFC 9293 3.7.1: the effective send MSS is the peer's MSS option
    /// (536 without one), limited by what our own link carries.
    fn take_peer_options(&mut self, o: &Options) {
        let peer = o.mss.map_or(DEFAULT_MSS, u32::from);
        self.snd_mss = peer.min(u32::from(self.our_mss)).max(MIN_MSS);
        // SACK and timestamps are used only if both SYNs offer them (RFC
        // 2018 2, RFC 7323 3.2).
        self.sack_ok &= o.sack_permitted;
        self.ts_ok &= o.timestamps.is_some();
        if let Some((val, _)) = o.timestamps
            && self.ts_ok
        {
            self.ts_recent = val;
            // RFC 6691: the MSS counts no options, and now every segment
            // carries a timestamp (Linux's mss:1448).
            self.snd_mss = self.snd_mss.saturating_sub(TS_LEN).max(MIN_MSS);
        }
    }

    /// RFC 7323 2.2: windows are scaled only if both SYNs carry the
    /// option; then each side shifts the windows it sends by its own
    /// shift. A shift above 14 counts as 14 (2.3).
    fn take_peer_wscale(&mut self, o: &Options) {
        match (self.ws_offer, o.window_scale) {
            (Some(ours), Some(theirs)) => {
                self.ws_ok = true;
                self.rcv_wscale = ours;
                self.snd_wscale = theirs.min(MAX_WSCALE);
            }
            _ => (self.ws_ok, self.rcv_wscale, self.snd_wscale) = (false, 0, 0),
        }
    }

    /// The window a segment offers, in bytes. The window field of a SYN
    /// or SYN-ACK is never scaled (RFC 7323 2.2).
    fn peer_window(&self, h: &Header) -> u32 {
        if h.has(SYN) {
            u32::from(h.window)
        } else {
            u32::from(h.window) << self.snd_wscale
        }
    }

    fn establish(&mut self, h: &Header) {
        self.set_state(State::Established);
        self.snd_wnd = self.peer_window(h);
        self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
        self.snd_wl1 = h.seq;
        self.snd_wl2 = h.ack;
        self.cc.init(self.snd_mss);
        // RFC 6298 5.7: a SYN that timed out gives no sample (Karn), and
        // data starts from a 3-second RTO.
        if self.syn_timed_out
            && self.rtt.srtt().is_none()
            && self.rtt.rto() < RTO_AFTER_SYN_TIMEOUT
        {
            self.rtt.reset(RTO_AFTER_SYN_TIMEOUT);
        }
        self.retries = 0;
    }

    // ---- segment arrives (RFC 9293 3.10.7) ---------------------------

    pub(crate) fn input(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        h: &Header,
        data: &[u8],
        stats: &mut Stats,
    ) {
        self.counters.segs_in += 1;
        self.clock = now;
        // RFC 7323 3.2: TSecr means something only with ACK set.
        self.peer_tsecr = h
            .options
            .timestamps
            .filter(|_| self.ts_ok && h.has(ACK))
            .map(|t| t.1)
            .filter(|&e| e != 0);
        if h.has(RST) {
            stats.tcp_rst_rx += 1;
        }
        if self.needs_iss() {
            return; // our SYN has not gone out yet: nothing to match
        }
        match self.state {
            State::Closed | State::Listen => {}
            State::SynSent => self.input_syn_sent(now, h, data),
            _ => self.input_other(now, cfg, h, data, stats),
        }
        // An ACK that may wait starts the delayed-ACK timer; one that is
        // already running keeps its deadline (RFC 9293 MUST-40: less
        // than 0.5 s after the first unacknowledged segment).
        if self.ack_delayed
            && self.ack_deadline.is_none()
            && let Some(d) = self.delayed_ack
        {
            self.ack_deadline = Some(now + d);
        }
    }

    /// 3.10.7.3: we sent a SYN and wait for the peer's.
    fn input_syn_sent(&mut self, now: Instant, h: &Header, data: &[u8]) {
        // "First, check the ACK bit": it must cover our SYN, no more.
        let ack_ok = h.has(ACK);
        if ack_ok && (h.ack.le(self.iss) || h.ack.gt(self.snd_nxt)) {
            if !h.has(RST) {
                self.pending_rst = Some((h.ack, None));
            }
            return;
        }
        // "Second, check the RST bit": only one that acknowledges our SYN
        // counts (RFC 5961 3.2 leaves SYN-SENT as RFC 793 had it).
        if h.has(RST) {
            if ack_ok {
                self.fail(Error::ConnectionRefused);
            }
            return;
        }
        // "Fourth, check the SYN bit".
        if !h.has(SYN) {
            return;
        }
        self.irs = h.seq;
        self.rcv_nxt = h.seq + 1;
        self.adv_edge = self.rcv_nxt; // nothing offered in this space yet
        self.take_peer_options(&h.options);
        self.take_peer_wscale(&h.options);
        if ack_ok {
            self.ack_new(now, h.ack);
            self.establish(h);
            self.ack_now = true;
            // Data in a SYN-ACK is rare but legal: "continue processing at
            // the sixth step".
            self.text_and_fin(h.seq + 1, data, h.has(FIN), h.has(PSH));
            return;
        }
        // Both sides sent a SYN: a simultaneous open (3.5, Figure 7). Our
        // SYN goes out again, now as a SYN-ACK.
        self.snd_wnd = u32::from(h.window);
        self.max_snd_wnd = self.snd_wnd;
        self.snd_wl1 = h.seq;
        self.set_state(State::SynReceived);
        self.rtx_next = self.iss;
        self.rtx_end = self.iss + 1;
    }

    /// The acceptability test of 3.10.7.4, Table 6.
    fn acceptable(&self, seq: Seq, seg_len: u32) -> bool {
        let wnd = self.rcv_wnd();
        let end = self.rcv_nxt + wnd;
        match (seg_len, wnd) {
            (0, 0) => seq == self.rcv_nxt,
            (0, _) => seq.in_range(self.rcv_nxt, end),
            (_, 0) => false,
            _ => {
                seq.in_range(self.rcv_nxt, end)
                    || (seq + (seg_len - 1)).in_range(self.rcv_nxt, end)
            }
        }
    }

    /// RFC 7323 5.3, R1: a segment whose timestamp is older than
    /// TS.Recent is an old duplicate (from before the sequence numbers
    /// wrapped, say), whatever its sequence number.
    fn paws_fails(&self, now: Instant, h: &Header) -> bool {
        let Some((val, _)) = h.options.timestamps else {
            return false;
        };
        // 5.5: a TS.Recent older than 24 days is not trusted.
        let valid = self.ts_recent_at.is_none_or(|t| now.since(t) < PAWS_IDLE);
        self.ts_ok
            && self.state.is_synchronized()
            && !h.has(RST)
            && valid
            && ts_before(val, self.ts_recent)
    }

    /// 3.10.7.4: SYN-RECEIVED and the synchronized states.
    fn input_other(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        h: &Header,
        data: &[u8],
        stats: &mut Stats,
    ) {
        let seg_len = h.seg_len(data.len());
        if self.state == State::SynReceived && h.has(SYN) && !h.has(RST) {
            // The other half of a simultaneous open: the peer's SYN-ACK
            // for our SYN. Its SYN is old news (we hold IRS already), so
            // Table 6 rejects it; take its ACK instead, as Figure 7 line 6
            // does, and Linux since 2024 (commit 23e89e8ee7be).
            if self.active
                && h.has(ACK)
                && h.seq == self.irs
                && h.ack == self.snd_nxt
            {
                self.ack_new(now, h.ack);
                self.establish(h);
                self.ack_now = true;
                return;
            }
            // The peer sent its SYN again: our SYN-ACK was lost.
            if !h.has(ACK) && h.seq == self.irs {
                self.rtx_next = self.iss;
                self.rtx_end = self.iss + 1;
                return;
            }
        }

        // PAWS comes before the window check (RFC 7323 5.3): ACK the old
        // duplicate and drop it.
        if self.paws_fails(now, h) {
            stats.tcp_paws_rejected += 1;
            self.oow_ack(now, cfg, true, stats);
            return;
        }

        // "First, check sequence number".
        if !self.acceptable(h.seq, seg_len) {
            stats.tcp_out_of_window += 1;
            if h.has(RST) {
                return; // RFC 5961 3.2: out of window, silently dropped
            }
            // A zero window takes no data, but "special allowance should
            // be made to accept valid ACKs" (a zero-window probe's ACK).
            if self.rcv_wnd() == 0 && h.seq == self.rcv_nxt && h.has(ACK) {
                self.ack_field(now, cfg, h, data.len(), stats);
            }
            // A copy of data we already took, ending exactly at RCV.NXT:
            // the sender timed out because our ACK was lost. Echo this
            // copy's timestamp (R3), or the sender's RTT sample runs from
            // the first copy and includes its timeout, and every lost ACK
            // makes the next RTO longer (RFC 7323 Appendix H (f)(1);
            // Linux's tcp_sequence() keeps such a segment in the window).
            if self.ts_ok
                && seg_len > 0
                && h.seq + seg_len == self.rcv_nxt
                && let Some((val, _)) = h.options.timestamps
                && !ts_before(val, self.ts_recent)
            {
                self.ts_recent = val;
                self.ts_recent_at = Some(now);
            }
            if self.state == State::TimeWait && h.has(FIN) {
                // The peer did not get our ACK of its FIN: ACK it again
                // and wait the full time again (3.10.7.4, eighth step).
                self.close_deadline = Some(now + cfg.time_wait);
            }
            // Segments that carry nothing are ACKed at a limited rate, so
            // that two confused stacks cannot ACK each other forever.
            let empty = seg_len == 0 || h.has(SYN);
            self.oow_ack(now, cfg, empty, stats);
            return;
        }

        // R3: the timestamp to echo. Only from a segment at or before the
        // last ACK we sent, so a delayed ACK echoes the oldest one (4.3).
        if self.ts_ok
            && !h.has(RST)
            && let Some((val, _)) = h.options.timestamps
            && !ts_before(val, self.ts_recent)
            && h.seq.le(self.last_ack_sent)
        {
            self.ts_recent = val;
            self.ts_recent_at = Some(now);
        }

        // "Second, check the RST bit".
        if h.has(RST) {
            // RFC 5961 3.2: only an exact match resets; any other RST in
            // the window may be a blind guess, and gets a challenge ACK.
            if cfg.rfc5961 && h.seq != self.rcv_nxt {
                self.challenge_ack(now, cfg, stats);
                return;
            }
            match self.state {
                State::SynReceived if !self.active => {
                    // Back to LISTEN: for us, drop the half-open child.
                    self.set_state(State::Closed);
                }
                State::SynReceived => self.fail(Error::ConnectionRefused),
                State::Established
                | State::FinWait1
                | State::FinWait2
                | State::CloseWait => self.fail(Error::ConnectionReset),
                // RFC 1337's fix F1: a RST must not cut TIME-WAIT short
                // (RFC 9293 still says to close; so does Linux by
                // default).
                State::TimeWait if cfg.rfc1337 => {}
                _ => self.set_state(State::Closed),
            }
            return;
        }

        // "Fourth, check the SYN bit" (the third, security, is unused).
        if h.has(SYN) {
            if self.state == State::SynReceived && !self.active {
                self.set_state(State::Closed);
                return;
            }
            if cfg.rfc5961 {
                // RFC 5961 4.2: any SYN here gets a challenge ACK; a peer
                // that really restarted answers it with a RST.
                self.challenge_ack(now, cfg, stats);
            } else {
                // RFC 793: a SYN in the window resets the connection.
                self.pending_rst = Some((self.snd_nxt, None));
                self.fail(Error::ConnectionReset);
            }
            return;
        }

        // "Fifth, check the ACK field".
        if !h.has(ACK) {
            return;
        }
        if self.state == State::SynReceived {
            if h.ack.gt(self.snd_una) && h.ack.le(self.snd_nxt) {
                self.establish(h);
            } else {
                self.pending_rst = Some((h.ack, None));
                return;
            }
        }
        if !self.ack_field(now, cfg, h, data.len(), stats) {
            return;
        }
        let fin_acked = self.fin_seq.is_some_and(|f| self.snd_una.gt(f));
        match self.state {
            State::FinWait1 if fin_acked => {
                self.set_state(State::FinWait2);
                if self.released {
                    self.close_deadline = Some(now + cfg.fin_timeout);
                }
            }
            State::Closing if fin_acked => {
                self.set_state(State::TimeWait);
                self.close_deadline = Some(now + cfg.time_wait);
            }
            State::LastAck if fin_acked => {
                self.set_state(State::Closed);
                return;
            }
            _ => {}
        }

        // "Sixth, check the URG bit": urgent data is delivered inline, as
        // RFC 6093 advises; the pointer is ignored.
        // "Seventh, process the segment text" and "Eighth, check the FIN
        // bit". New data for a socket the application has closed can
        // never be read: RFC 9293 3.6.1 (SHLD-3) and RFC 2525 2.17 want a
        // RST, to show that data was lost (Linux: TCPAbortOnData).
        let end = h.seq + data.len() as u32;
        if cfg.close_rst
            && self.released
            && matches!(self.state, State::FinWait1 | State::FinWait2)
            && !data.is_empty()
            && end.gt(self.rcv_nxt)
        {
            stats.tcp_abort_on_data += 1;
            self.pending_rst = Some((h.ack, None));
            self.set_state(State::Closed);
            return;
        }
        self.text_and_fin(h.seq, data, h.has(FIN), h.has(PSH));
        if self.state == State::TimeWait && h.has(FIN) {
            self.close_deadline = Some(now + cfg.time_wait);
        }
    }

    /// The ACK field of a segment in a synchronized state. Returns false
    /// when the segment must be dropped.
    fn ack_field(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        h: &Header,
        data_len: usize,
        stats: &mut Stats,
    ) -> bool {
        // RFC 9293: "If the ACK acks something not yet sent (SEG.ACK >
        // SND.NXT), then send an ACK, drop the segment". RFC 5961 5.2 adds
        // the lower bound SND.UNA - MAX.SND.WND, against blind data
        // injection.
        let oldest = Seq(self.snd_una.0.wrapping_sub(self.max_snd_wnd));
        if self.probe_end == Some(h.ack) && h.ack == self.snd_nxt + 1 {
            // The receiver took the byte of a zero-window probe: it
            // counts as sent now (RFC 9293 3.8.6.1).
            self.snd_nxt = h.ack;
        }
        // Any acceptable ACK answers the probes (MUST-37).
        self.persist_unanswered = 0;
        if h.ack.gt(self.snd_nxt) || (cfg.rfc5961 && h.ack.lt(oldest)) {
            self.challenge_ack(now, cfg, stats);
            return false;
        }
        // RFC 6675 Update(): the SACK blocks first, against the old
        // SND.UNA.
        let sacked = if self.sack_ok {
            let blocks = h.options.sack_blocks();
            self.scoreboard.update(blocks, self.snd_una, self.snd_nxt)
        } else {
            0
        };
        let advanced = h.ack.gt(self.snd_una);
        if advanced {
            let acked = h.ack - self.snd_una;
            let recovering = self.in_fast_recovery;
            let cwnd_limited = self.cwnd_limited();
            self.ack_new(now, h.ack);
            // In fast recovery the window stays where the loss put it.
            if !recovering {
                let srtt = self.rtt.srtt();
                self.cc.on_ack(&Ack {
                    now,
                    acked,
                    cwnd_limited,
                    srtt,
                });
            }
        }
        // A duplicate ACK as RFC 5681 2 defines it; with SACK, RFC 6675
        // 2's: an ACK that SACKs new data, even if it moves SND.UNA too.
        let dup = if self.sack_ok {
            sacked > 0
        } else {
            !advanced && self.is_dup_ack(h, data_len)
        };
        if dup {
            self.dup_ack(now, cfg, stats);
        }
        if self.in_fast_recovery {
            self.mark_lost(cfg);
        }
        // Window update: only from a segment newer than the last one we
        // took the window from (3.10.7.4, SND.WL1 and SND.WL2), or from
        // any ACK that moves SND.UNA. SND.WND is an offset from SND.UNA:
        // moving one without the other slides the right edge past what
        // the peer offered (a retransmission with a newer ACK does that;
        // Linux: tcp_may_update_window, `after(ack, tp->snd_una)`).
        if self.snd_una.le(h.ack)
            && (advanced
                || self.snd_wl1.lt(h.seq)
                || (self.snd_wl1 == h.seq && self.snd_wl2.le(h.ack)))
        {
            self.snd_wnd = self.peer_window(h);
            self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
            self.snd_wl1 = h.seq;
            self.snd_wl2 = h.ack;
        }
        true
    }

    /// SND.UNA moves to `ack`. Drops what it covers from the send buffer
    /// and the transmission records, takes an RTT sample if Karn's rule
    /// allows one, and restarts or stops the timer (RFC 6298 5.2, 5.3).
    fn ack_new(&mut self, now: Instant, ack: Seq) -> Option<Duration> {
        let acked = ack - self.snd_una;
        self.counters.bytes_acked += u64::from(acked);
        self.snd_una = ack;
        self.tx.ack_to(ack);
        self.rtx_next = self.rtx_next.max(ack);
        if self.rtx_end.lt(self.rtx_next) {
            self.rtx_end = self.rtx_next;
        }
        // Karn's rule, the way Linux applies it (tcp_clean_rtx_queue): no
        // sample from an ACK that covers anything sent twice; otherwise
        // the oldest segment it covers gives the sample.
        let mut first = None;
        let mut again = false;
        while let Some(s) = self.sent.front_mut() {
            if s.end.le(ack) {
                first.get_or_insert(s.at);
                again |= s.retransmitted;
                self.sent.pop_front();
            } else {
                if s.seq.lt(ack) {
                    s.seq = ack;
                }
                break;
            }
        }
        let sample = match (first, again) {
            (Some(at), false) => Some(now - at),
            _ => None,
        };
        // RFC 7323 4: with timestamps the echo names the transmission the
        // ACK answers, so Karn's ambiguity is gone (Linux falls back on it
        // the same way, in tcp_ack_update_rtt).
        let sample = match (sample, first) {
            (None, Some(_)) if self.rtt_held.is_none() => self.ts_rtt(),
            _ => sample,
        };
        if self.rtt_held.is_some_and(|h| ack.ge(h)) {
            self.rtt_held = None;
        }
        if let Some(r) = sample {
            self.rtt.sample(r);
        }
        self.retries = 0;
        self.rtx_deadline = if self.snd_una == self.snd_nxt {
            None
        } else {
            Some(now + self.rtt.rto())
        };
        self.dup_acks = 0;
        self.scoreboard.ack_to(ack);
        if self.in_fast_recovery {
            self.partial_or_full(now, ack, acked);
        } else {
            self.dup_credit = 0;
        }
        if self.rto_recover.is_some_and(|r| self.snd_una.ge(r)) {
            self.rto_recover = None;
        }
        sample
    }

    /// RFC 5681 2, "DUPLICATE ACKNOWLEDGMENT": data outstanding, the
    /// segment carries no data, no SYN or FIN, acknowledges SND.UNA and
    /// does not change the window.
    fn is_dup_ack(&self, h: &Header, data_len: usize) -> bool {
        self.snd_una != self.snd_nxt
            && data_len == 0
            && !h.has(SYN)
            && !h.has(FIN)
            && h.ack == self.snd_una
            && self.peer_window(h) == self.snd_wnd
    }

    fn dup_ack(&mut self, now: Instant, cfg: &TcpConfig, stats: &mut Stats) {
        self.dup_acks += 1;
        self.counters.dup_acks_in += 1;
        stats.tcp_dup_acks_rx += 1;
        // Not while the go-back after a timeout is still being
        // acknowledged: those duplicates say nothing (RFC 6582 4, RFC
        // 6675 5.1). NewReno without SACK waits until the cumulative ACK
        // "covers more than recover" (RFC 6582 3.2 step 2): the copies
        // the go-back sent of data the peer had produce duplicates of an
        // ACK of exactly `recover`.
        let newreno = !self.sack_ok && self.cc.partial_ack_continues();
        let old = newreno && !self.snd_una.gt(self.recover);
        if !cfg.fast_retransmit
            || self.rto_recover.is_some()
            || (old && !self.in_fast_recovery)
        {
            return;
        }
        if !self.sack_ok {
            // Without SACK, each duplicate ACK is a segment that has left
            // the network: room for new data (RFC 3042's limited transmit;
            // in recovery, RFC 5681 3.2's window inflation).
            self.dup_credit += self.snd_mss;
        }
        if self.in_fast_recovery {
            return;
        }
        // RFC 5681 3.2: the third duplicate ACK means the segment at
        // SND.UNA was lost; send it again now instead of waiting for the
        // timer. With SACK, RFC 6675 5 (2) can tell sooner: enough data
        // SACKed above SND.UNA.
        let thresh = cfg.dup_ack_threshold;
        let sack_lost = self.sack_ok
            && self.scoreboard.lost_below(thresh, self.snd_mss).is_some();
        if self.dup_acks < thresh && !sack_lost {
            return;
        }
        let flight = self.snd_nxt - self.snd_una;
        self.rtx_next = self.snd_una;
        self.rtx_end = (self.snd_una + self.snd_mss).min(self.snd_nxt);
        self.in_fast_recovery = true;
        self.recover = self.snd_nxt;
        self.rescue_rxt = Some(self.rtx_end);
        self.rtx_sent.clear();
        self.rtx_again.clear();
        self.counters.fast_retransmits += 1;
        stats.tcp_fast_retransmits += 1;
        if self.sack_ok {
            stats.tcp_sack_recoveries += 1;
        }
        self.cc.on_fast_retransmit(now, flight);
        self.mark_lost(cfg);
    }

    /// An ACK of new data during fast recovery.
    fn partial_or_full(&mut self, now: Instant, ack: Seq, acked: u32) {
        let reno = !self.sack_ok && !self.cc.partial_ack_continues();
        if ack.ge(self.recover) || reno {
            // A full ACK ends recovery (RFC 6582 3.2 step 3, RFC 6675 5
            // (A)); for Reno so does any new ACK (RFC 5681 3.2 step 6),
            // whatever is still missing.
            self.in_fast_recovery = false;
            self.dup_credit = 0;
            self.rtx_sent.clear();
            self.rtx_again.clear();
            self.cc.on_recovery_end(now);
            return;
        }
        if self.sack_ok {
            return; // RFC 6675: the scoreboard knows the other holes
        }
        // NewReno's partial ACK: the segment it stops at was lost too.
        // Send it again, and deflate by what the ACK covered, adding one
        // segment back (RFC 6582 3.2 step 3).
        self.rtx_next = ack;
        self.rtx_end = (ack + self.snd_mss).min(self.snd_nxt);
        let back = if acked >= self.snd_mss {
            self.snd_mss
        } else {
            0
        };
        self.dup_credit = (self.dup_credit + back).saturating_sub(acked);
    }

    /// RFC 6675 IsLost(): every unSACKed byte below the boundary the
    /// scoreboard gives is lost, and joins the range to send again
    /// (beyond what was sent again already: HighRxt, here `rtx_next`).
    fn mark_lost(&mut self, cfg: &TcpConfig) {
        if !self.sack_ok {
            return;
        }
        let thresh = cfg.dup_ack_threshold;
        if let Some(l) = self.scoreboard.lost_below(thresh, self.snd_mss)
            && self.rtx_end.lt(l)
        {
            self.rtx_end = l;
        }
        // Lost retransmissions: still missing, although the peer has
        // SACKed data that left after them.
        let Some(high) = self.scoreboard.high() else {
            return;
        };
        let mut i = 0;
        while let Some(&(s, e, nxt)) = self.rtx_sent.get(i) {
            let s = s.max(self.snd_una);
            let missing = s.lt(e) && self.scoreboard.sacked_in(s, e) < e - s;
            if !missing || high.gt(nxt) {
                self.rtx_sent.remove(i);
                if missing {
                    self.rtx_again.push_back((s, e));
                    self.counters.lost_retransmits += 1;
                }
            } else {
                i += 1;
            }
        }
    }

    /// The first byte of `rtx_again` still missing at the peer.
    fn again_seq(&self) -> Option<Seq> {
        self.rtx_again.iter().find_map(|&(s, e)| {
            let mut s = s.max(self.snd_una);
            while let Some((_, end)) = self.scoreboard.covering(s) {
                s = end;
            }
            s.lt(e).then_some(s)
        })
    }

    /// RFC 7661's question: was the window what limited the sender? In
    /// slow start Linux lets it grow while it is less than twice what is
    /// in flight (tcp_is_cwnd_limited).
    fn cwnd_limited(&self) -> bool {
        let (cwnd, pipe) = (self.cc.cwnd(), self.pipe());
        if cwnd < self.cc.ssthresh() {
            cwnd < pipe.saturating_mul(2)
        } else {
            pipe.saturating_add(self.snd_mss) > cwnd
        }
    }

    /// TSval: a millisecond clock (RFC 7323 5.4 allows 1 ms to 1 s per
    /// tick; Linux ticks every 1 ms) plus this connection's offset.
    fn ts_now(&self) -> u32 {
        ((self.clock.micros() / 1000) as u32).wrapping_add(self.ts_offset)
    }

    /// An RTT sample from the echoed timestamp of the segment being
    /// processed: at least one tick, as Linux counts it.
    fn ts_rtt(&self) -> Option<Duration> {
        let ms = self.ts_now().wrapping_sub(self.peer_tsecr?);
        (ms < 1 << 31).then(|| Duration::from_millis(u64::from(ms.max(1))))
    }

    /// Segment text and FIN (3.10.7.4, seventh and eighth steps).
    fn text_and_fin(&mut self, seq: Seq, data: &[u8], fin: bool, psh: bool) {
        if !data.is_empty() && self.state.receives_data() {
            let edge = self.rcv_nxt + self.rcv_wnd();
            let ins = self.rx.insert_upto(self.rcv_nxt, edge, seq, data);
            if self.sack_ok && ins.out_of_order {
                self.reported.arrived(seq, self.rx.ooo_blocks());
            }
            self.rcv_nxt += ins.advanced;
            self.counters.bytes_received += u64::from(ins.advanced);
            if self.released {
                self.rx.discard();
            }
            if ins.out_of_order || ins.filled_gap || ins.advanced == 0 {
                // RFC 5681 4.2: out-of-order data, and data that fills a
                // gap, are acknowledged at once (the duplicate ACKs that
                // drive the sender's fast retransmit).
                self.ack_now = true;
            } else {
                self.unacked_segs += 1;
                self.unacked_bytes += ins.advanced;
                let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                self.rcv_mss_seen = self.rcv_mss_seen.max(len);
                self.ack_in_order(psh);
            }
        } else if !data.is_empty() {
            self.ack_now = true;
        }
        if fin && self.state.receives_data() {
            let at = seq + data.len() as u32;
            if at.in_range(self.rcv_nxt, self.rcv_nxt + self.rcv_wnd() + 1) {
                self.fin_at = Some(at);
            }
        }
        if self.fin_at == Some(self.rcv_nxt) && !self.fin_received {
            self.fin_at = None;
            self.fin_received = true;
            self.rcv_nxt += 1;
            self.ack_now = true;
            let fin_acked = self.fin_seq.is_some_and(|f| self.snd_una.gt(f));
            match self.state {
                State::Established => self.set_state(State::CloseWait),
                State::FinWait1 if fin_acked => self.set_state(State::TimeWait),
                State::FinWait1 => self.set_state(State::Closing),
                State::FinWait2 => self.set_state(State::TimeWait),
                _ => {}
            }
        }
    }

    /// When to acknowledge data that arrived in order (RFC 9293 3.8.6.3).
    fn ack_in_order(&mut self, psh: bool) {
        if self.delayed_ack.is_none() {
            // Chapters 6 to 8: every second segment at once, the others
            // at the end of the batch, with the application's answer.
            if self.unacked_segs >= 2 {
                self.ack_now = true;
            } else {
                self.ack_due = true;
            }
            return;
        }
        // SHLD-19: an ACK for at least every second full-sized segment;
        // Linux sends one once more than a full segment is unacknowledged.
        if self.unacked_bytes > u32::from(self.our_mss) {
            self.ack_now = true;
        } else if psh && self.ack_push {
            // PSH ends a write. Its sender may hold its next small segment
            // until this ACK arrives (Nagle): no timer, the end of the
            // batch, so an answer made at once still carries the ACK.
            self.ack_due = true;
        } else {
            self.ack_delayed = true;
        }
    }

    /// RFC 5961 7: at most `challenge_ack_limit` challenge ACKs per
    /// interval, per connection (a limit shared by all connections is a
    /// side channel: CVE-2016-5696).
    fn challenge_ack(&mut self, now: Instant, cfg: &TcpConfig, s: &mut Stats) {
        if now.since(self.challenge_start) >= cfg.challenge_ack_interval {
            self.challenge_start = now;
            self.challenge_count = 0;
        }
        if self.challenge_count >= cfg.challenge_ack_limit {
            s.tcp_challenge_acks_suppressed += 1;
            return;
        }
        self.challenge_count += 1;
        self.counters.challenge_acks += 1;
        s.tcp_challenge_acks += 1;
        self.ack_now = true;
    }

    /// The ACK RFC 9293 sends for an unacceptable segment. For segments
    /// that carry nothing, at most one per `oow_ack_interval`, like
    /// Linux's tcp_invalid_ratelimit.
    fn oow_ack(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        limited: bool,
        s: &mut Stats,
    ) {
        if limited {
            if let Some(t) = self.last_oow_ack
                && now.since(t) < cfg.oow_ack_interval
            {
                s.tcp_oow_acks_suppressed += 1;
                return;
            }
            self.last_oow_ack = Some(now);
        }
        self.ack_now = true;
    }

    /// An ICMP error quoting a segment of ours whose sequence number was
    /// `seq` (RFC 5927 4.1: it must lie in SND.UNA..SND.NXT).
    pub(crate) fn icmp_error(&mut self, e: Error, seq: Seq) -> bool {
        if !seq.in_range(self.snd_una, self.snd_nxt) {
            return false;
        }
        // RFC 1122 4.2.3.9: protocol and port unreachable are hard
        // errors; Linux, too, aborts a connect that gets one.
        let hard = matches!(e, Error::Unreachable { code: 2 | 3, .. });
        if self.state == State::SynSent && hard {
            self.fail(e);
        } else {
            self.soft_error = Some(e);
        }
        true
    }

    // ---- timers (RFC 9293 3.10.8) ------------------------------------

    pub(crate) fn poll_at(&self) -> Option<Instant> {
        let flow = earliest(self.ack_deadline, self.persist_deadline);
        earliest(earliest(self.rtx_deadline, self.close_deadline), flow)
    }

    /// The retransmission timer is due.
    pub(crate) fn rto_due(&self, now: Instant) -> bool {
        self.rtx_deadline.is_some_and(|d| now >= d)
    }

    /// The timer fired, but what we sent has not left the host yet: it
    /// waits for ARP. Sending it again would only queue a second copy
    /// behind the first, so wait another RTO instead (Linux does the
    /// same: __tcp_retransmit_skb returns -EBUSY while
    /// skb_still_in_host_queue). ARP gives up after a few seconds, so
    /// this cannot go on for ever.
    /// Its time on the wire is unknown too, so, as for a retransmitted
    /// segment, no RTT sample may come from it: a SYN that waited a second
    /// for ARP once gave rnet an SRTT of a second.
    pub(crate) fn defer_rto(&mut self, now: Instant) {
        self.rtx_deadline = Some(now + self.rtt.rto());
        for s in self.sent.iter_mut() {
            s.retransmitted = true;
        }
        self.rtt_held = Some(self.snd_nxt);
    }

    pub(crate) fn on_timer(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        stats: &mut Stats,
    ) {
        if self.close_deadline.is_some_and(|d| now >= d) {
            self.close_deadline = None;
            if matches!(self.state, State::TimeWait | State::FinWait2) {
                self.set_state(State::Closed);
            }
        }
        if self.rtx_deadline.is_some_and(|d| now >= d) {
            self.on_rto(now, cfg, stats);
        }
        if self.ack_deadline.is_some_and(|d| now >= d) {
            self.ack_deadline = None;
            if self.ack_delayed {
                stats.tcp_delayed_acks += 1;
                self.ack_now = true;
            }
        }
        if self.persist_deadline.is_some_and(|d| now >= d) {
            self.on_persist(cfg, stats);
        }
    }

    /// The persist timer fired: nothing is in flight, data waits, and the
    /// window keeps it waiting. The next segment is forced out (RFC 9293
    /// 3.8.6.1, 3.8.6.2.1 rule 4). A peer that answers none of `retries`
    /// probes in a row is given up; one that answers keeps the
    /// connection open for as long as it likes (MUST-37).
    fn on_persist(&mut self, cfg: &TcpConfig, stats: &mut Stats) {
        self.persist_deadline = None;
        if self.persist_unanswered >= cfg.retries {
            self.fail(Error::TimedOut);
            return;
        }
        self.persist_unanswered += 1;
        self.persist_backoff = self.persist_backoff.saturating_add(1);
        self.persist_due = true;
        stats.tcp_window_probes += 1;
    }

    /// Bytes of new data the windows allow now, ignoring Nagle and SWS
    /// avoidance: what a forced segment may carry.
    fn usable(&self) -> u32 {
        let wnd_end = self.snd_una + self.snd_wnd;
        let rwnd = if self.snd_nxt.lt(wnd_end) {
            wnd_end - self.snd_nxt
        } else {
            0
        };
        rwnd.min(self.cwnd_room())
    }

    fn sending(&self) -> bool {
        // CLOSING too: the peer's FIN can arrive while our FIN still
        // waits behind unsent data (RFC 9293 3.10.4 enters FIN-WAIT-1 at
        // CLOSE, before the FIN is sent; Linux keeps sending there).
        matches!(
            self.state,
            State::Established
                | State::CloseWait
                | State::FinWait1
                | State::Closing
                | State::LastAck
        )
    }

    /// Whether the persist timer should run: data queued, none in flight,
    /// and the windows hold it back. Called after every output pass,
    /// when nothing more goes out.
    fn update_persist(&mut self, now: Instant) {
        if self.persist_due {
            return; // the forced segment has not gone out yet
        }
        let waiting = self.window_bound();
        if !waiting {
            self.persist_deadline = None;
            self.persist_backoff = 0;
            return;
        }
        if self.persist_deadline.is_none() {
            // SHLD-29, SHLD-30: the first probe after an RTO, then
            // exponentially further apart (Linux: tcp_probe0_when).
            let max = self.rtt.max();
            let shift = self.persist_backoff.min(16);
            let wait = self.rtt.rto().checked_mul(1 << shift).unwrap_or(max);
            self.persist_deadline = Some(now + wait.min(max));
        }
    }

    /// Data waits, nothing is in flight, and the window lets nothing go:
    /// the persist timer's case.
    fn window_bound(&self) -> bool {
        self.sending()
            && self.snd_nxt.lt(self.tx.end())
            && self.snd_nxt == self.snd_una
            && self.data_room() == 0
    }

    /// An output pass would arm the persist timer: data the application
    /// queued since the window closed, with no timer running yet.
    /// `tcp_poll` must not skip such a socket as idle (chapter 18's seeds
    /// found the hang when it did).
    pub(crate) fn persist_unarmed(&self) -> bool {
        !self.persist_due
            && self.persist_deadline.is_none()
            && self.window_bound()
    }

    /// RFC 6298 5.4 to 5.6.
    fn on_rto(&mut self, now: Instant, cfg: &TcpConfig, stats: &mut Stats) {
        stats.tcp_timeouts += 1;
        self.counters.timeouts += 1;
        let handshake = self.snd_una == self.iss;
        let limit = match self.state {
            State::SynSent => cfg.syn_retries,
            State::SynReceived => cfg.synack_retries,
            _ => cfg.retries,
        };
        if self.retries >= limit {
            // RFC 9293 3.8.3: R2 reached; tell the user (with the ICMP
            // error that explains it, if one came: RFC 1122 4.2.3.9).
            self.fail(self.soft_error.unwrap_or(Error::TimedOut));
            return;
        }
        self.retries += 1;
        self.syn_timed_out |= handshake;
        // 5.4: retransmit the earliest unacknowledged segment. Without a
        // congestion window rnet then sends everything outstanding again
        // at once; chapter 11's algorithms hold that back.
        let flight = self.snd_nxt - self.snd_una;
        self.rtx_next = self.snd_una;
        self.rtx_end = self.snd_nxt;
        if !handshake {
            self.rto_recover = Some(self.snd_nxt);
            self.recover = self.snd_nxt;
        }
        // A timeout in fast recovery belongs to the congestion event that
        // began it: like Linux (tcp_enter_loss), keep its ssthresh.
        let again = self.retries > 1 || self.in_fast_recovery;
        self.in_fast_recovery = false;
        self.dup_acks = 0;
        self.dup_credit = 0;
        self.rtx_sent.clear();
        self.rtx_again.clear();
        // RFC 2018 8, RFC 6675 5.1: the receiver may have dropped what it
        // SACKed; forget it (the next ACK says what it still holds).
        self.scoreboard.clear();
        if !handshake {
            self.cc.on_timeout(now, flight, again);
        }
        // 5.5 back off the timer, 5.6 start it again.
        self.rtt.back_off();
        self.rtx_deadline = Some(now + self.rtt.rto());
    }

    // ---- what to send -------------------------------------------------

    /// RFC 6675's pipe: what is in flight as congestion control counts
    /// it. Sent and not acknowledged, minus what the peer SACKed (or,
    /// without SACK, what duplicate ACKs say arrived), minus what is lost
    /// and waits to be sent again.
    fn pipe(&self) -> u32 {
        let arrived = if self.sack_ok {
            self.scoreboard.sacked()
        } else {
            self.dup_credit
        };
        (self.snd_nxt - self.snd_una)
            .saturating_sub(arrived)
            .saturating_sub(self.rtx_pending())
    }

    /// Bytes lost and not yet resent: `rtx_next..rtx_end` and the lost
    /// retransmissions, less what the peer has SACKed.
    fn rtx_pending(&self) -> u32 {
        let unsacked = |from: Seq, to: Seq| {
            let from = from.max(self.snd_una);
            if from.lt(to) {
                (to - from) - self.scoreboard.sacked_in(from, to)
            } else {
                0
            }
        };
        let again: u32 =
            self.rtx_again.iter().map(|&(s, e)| unsacked(s, e)).sum();
        unsacked(self.rtx_next, self.rtx_end) + again
    }

    fn cwnd_room(&self) -> u32 {
        let pipe = self.pipe();
        let cwnd = self.cc.cwnd();
        // With nothing in flight one segment may always go, or a small
        // window could stop the connection for good.
        if pipe == 0 {
            return cwnd.max(self.snd_mss);
        }
        // Whole segments only (RFC 6675 5 (C): "cwnd - pipe >= 1 SMSS"),
        // like Linux, which counts its window in segments.
        match cwnd.saturating_sub(pipe) {
            r if r < self.snd_mss => 0,
            r => r,
        }
    }

    fn syn_unacked(&self) -> bool {
        matches!(self.state, State::SynSent | State::SynReceived)
            && self.iss_chosen
            && self.snd_una == self.iss
    }

    fn syn_ready(&self) -> bool {
        self.syn_unacked()
            && (self.snd_nxt == self.iss
                || (self.rtx_next == self.iss && self.rtx_end.gt(self.iss)))
    }

    /// The next byte to send again: from `rtx_next` on, skipping what the
    /// peer has SACKed (RFC 6675 NextSeg rule 1), before `rtx_end`.
    fn rtx_seq(&self) -> Option<Seq> {
        let mut s = self.rtx_next;
        while let Some((_, end)) = self.scoreboard.covering(s) {
            s = end;
        }
        s.lt(self.rtx_end).then_some(s)
    }

    fn rtx_ready(&self) -> bool {
        if self.syn_unacked() || self.state == State::TimeWait {
            return false;
        }
        match self.again_seq().or_else(|| self.rtx_seq()) {
            // The segment at SND.UNA goes whatever the window says (RFC
            // 5681 3.2 step 3, RFC 6582's partial ACK, RFC 6298 5.4).
            Some(s) => s == self.snd_una || self.cwnd_room() > 0,
            None => self.rescue_ready(),
        }
    }

    /// RFC 6675 NextSeg rule 4: when nothing known lost waits and no new
    /// data can go, one segment ending at the highest unSACKed byte, once
    /// per recovery, after SND.UNA has passed RescueRxt. It keeps ACKs
    /// coming when the tail of a flight was lost.
    fn rescue_ready(&self) -> bool {
        self.in_fast_recovery
            && self.sack_ok
            && self.rescue_rxt.is_none_or(|r| self.snd_una.gt(r))
            && self.rescue_end().is_some()
            && self.data_room() == 0
            && self.cwnd_room() > 0
    }

    /// One past the highest unSACKed byte outstanding.
    fn rescue_end(&self) -> Option<Seq> {
        let mut end = self.snd_nxt;
        if let Some(&(a, b)) = self.scoreboard.ranges().last()
            && b == end
        {
            end = a;
        }
        end.gt(self.snd_una).then_some(end)
    }

    /// Data that fits in one segment beside the options it will carry:
    /// the MSS counts no options (RFC 6691), and SACK blocks take up to
    /// 28 bytes next to a timestamp (already out of `snd_mss`).
    fn seg_room(&self) -> u32 {
        let blocks = self.sack_blocks_due().len() as u32;
        let opt = if blocks > 0 { 4 + 8 * blocks } else { 0 };
        self.snd_mss.saturating_sub(opt).max(1)
    }

    /// The SACK blocks the next ACK carries: those data waiting out of
    /// order make, most recent first (RFC 2018 4); 3 fit beside a
    /// timestamp, 4 without.
    fn sack_blocks_due(&self) -> Vec<(Seq, Seq)> {
        if !self.sack_ok || self.rx.out_of_order().1 == 0 {
            return Vec::new();
        }
        let max = if self.ts_ok { 3 } else { sack::MAX_BLOCKS };
        self.reported.current(self.rx.ooo_blocks(), max)
    }

    /// New data that may go now: what the windows allow, unless Nagle or
    /// sender-side SWS avoidance holds back a short segment.
    fn data_room(&self) -> usize {
        if !self.sending() || !self.snd_nxt.lt(self.tx.end()) {
            return 0;
        }
        let unsent = self.tx.end() - self.snd_nxt;
        let usable = self.usable();
        let n = unsent.min(usable).min(self.snd_mss);
        // RFC 9293 3.8.6.2.1, rule 1: a full-sized segment always goes.
        if n == 0 || n == self.snd_mss {
            return n as usize;
        }
        // A short segment. Once the application has closed, the last one
        // goes at once (Linux pushes it with TCP_NAGLE_OFF).
        if self.fin_queued {
            return n as usize;
        }
        // Nagle (3.7.4) as Linux and Minshall have it: hold a short
        // segment while an earlier short segment is unacknowledged.
        if !self.nodelay && self.snd_sml.gt(self.snd_una) {
            return 0;
        }
        // SWS avoidance, rules 2 and 3: send it if it is everything we
        // have (each write counts as pushed), or at least half the
        // largest window the peer has offered. Else wait for an ACK, or
        // for the persist timer (rule 4).
        if self.sws && unsent > usable && n < self.max_snd_wnd / 2 {
            return 0;
        }
        n as usize
    }

    fn fin_ready(&self) -> bool {
        self.fin_queued
            && self.fin_seq.is_none()
            && self.snd_nxt == self.tx.end()
            && matches!(
                self.state,
                State::FinWait1 | State::Closing | State::LastAck
            )
    }

    /// Whether `next_segment` has something to send.
    pub(crate) fn output_ready(&self, mode: Mode) -> bool {
        self.pending_rst.is_some()
            || !self.injected.is_empty()
            || self.syn_ready()
            || self.rtx_ready()
            || self.data_room() > 0
            || self.persist_due
            || self.fin_ready()
            || self.ack_now
            || (mode == Mode::Poll && self.ack_due)
    }

    /// The window offered so far, as it stands now that RCV.NXT may have
    /// moved on: up to the right edge furthest to the right that any of
    /// our ACKs has announced.
    fn offered(&self) -> u32 {
        if self.adv_edge.gt(self.rcv_nxt) {
            self.adv_edge - self.rcv_nxt
        } else {
            0
        }
    }

    /// The window to offer now, in bytes: a whole number of units of our
    /// scale (1 << rcv_wscale), at most 65535 units.
    fn window_now(&self) -> u32 {
        let unit = 1u32 << self.rcv_wscale;
        let max = 65535u32 << self.rcv_wscale;
        let free = self.rx.window().min(max);
        // The right edge does not move left (RFC 9293 SHLD-14), except by
        // less than a unit when the scale cannot express it (RFC 7323
        // 2.4); what the old edge let in is still taken (`rcv_wnd`).
        // Linux rounds up instead and lets its buffer stretch.
        let keep = self.offered() / unit * unit;
        let mut grow = free / unit * unit;
        if !self.sws {
            return grow.max(keep).min(max);
        }
        // Receiver SWS avoidance (3.8.6.2.2): move the edge only once it
        // can move by min(RCV.BUFF / 2, MSS), with the MSS the peer
        // really sends (1448 when timestamps take 12 bytes of 1460).
        let mss = self.rcv_mss();
        let cap = u32::try_from(self.rx.capacity()).unwrap_or(u32::MAX);
        let step = (cap / 2).min(mss);
        if free < self.offered().saturating_add(step) {
            return keep.min(max);
        }
        // Unscaled, offer whole segments, as Linux does: a window of 1500
        // makes a sender of 1448-byte segments send a 52-byte one too.
        if self.rcv_wscale == 0 && free >= mss {
            grow = free / mss * mss;
        }
        grow.max(keep).min(max)
    }

    /// The size of the segments the peer sends: our MSS until data comes,
    /// then the largest segment seen, at least 536 (RFC 9293 MUST-15's
    /// default). Linux keeps the same estimate (icsk_ack.rcv_mss).
    fn rcv_mss(&self) -> u32 {
        let ours = u32::from(self.our_mss);
        match self.rcv_mss_seen {
            0 => ours,
            n => n.clamp(DEFAULT_MSS.min(ours), ours),
        }
    }

    /// RCV.WND for the acceptability test and for what we accept: the
    /// window we offered or the one we would offer now, the larger
    /// (RFC 7323 2.4, rule 1).
    fn rcv_wnd(&self) -> u32 {
        self.offered().max(self.window_now())
    }

    /// The window field of a segment that is not a SYN.
    fn window_field(&self) -> u16 {
        (self.window_now() >> self.rcv_wscale) as u16
    }

    /// A header from us to the peer with `seq` and `flags`; with ACK set
    /// it carries RCV.NXT and settles the ACKs we owe.
    fn header(&mut self, seq: Seq, flags: u8) -> Header {
        let mut h = Header {
            src_port: self.local.port(),
            dst_port: self.remote.port(),
            seq,
            flags,
            ..Header::default()
        };
        if flags & ACK != 0 {
            h.ack = self.rcv_nxt;
            h.window = self.window_field();
            let wnd = u32::from(h.window) << self.rcv_wscale;
            self.adv_edge = self.adv_edge.max(self.rcv_nxt + wnd);
            self.ack_now = false;
            self.ack_due = false;
            self.unacked_segs = 0;
            self.unacked_bytes = 0;
            self.ack_delayed = false;
            self.ack_deadline = None;
            self.last_ack_sent = self.rcv_nxt;
            let blocks = self.sack_blocks_due();
            h.options.sack[..blocks.len()].copy_from_slice(&blocks);
            h.options.sack_len = blocks.len() as u8;
            // RFC 7323 3.2: once negotiated, on every segment but RST.
            if self.ts_ok {
                h.options.timestamps = Some((self.ts_now(), self.ts_recent));
            }
        }
        h
    }

    /// The next segment to send, if any: its header, with its data
    /// written to `out`. Called until it returns `None`.
    pub(crate) fn next_segment(
        &mut self,
        now: Instant,
        mode: Mode,
        out: &mut Vec<u8>,
        stats: &mut Stats,
    ) -> Option<Header> {
        out.clear();
        self.clock = now;
        let Some(h) = self.build_segment(now, mode, out, stats) else {
            // Nothing more to send: does the persist timer need to run?
            self.update_persist(now);
            return None;
        };
        self.counters.segs_out += 1;
        if !out.is_empty() {
            self.counters.data_segs_out += 1;
        }
        Some(h)
    }

    fn build_segment(
        &mut self,
        now: Instant,
        mode: Mode,
        out: &mut Vec<u8>,
        stats: &mut Stats,
    ) -> Option<Header> {
        if let Some((seq, ack)) = self.pending_rst.take() {
            stats.tcp_rst_tx += 1;
            let mut h = self.header(seq, RST);
            if let Some(a) = ack {
                h.flags |= ACK;
                h.ack = a;
            }
            return Some(h);
        }
        if let Some(i) = self.injected.pop_front() {
            out.extend_from_slice(&i.data);
            let mut h = self.header(i.seq, 0);
            (h.ack, h.flags, h.window) = (i.ack, i.flags, i.window);
            return Some(h);
        }
        if self.syn_ready() {
            return Some(self.syn_segment(now, stats));
        }
        if self.rtx_ready()
            && let Some(h) = self.retransmission(now, out, stats)
        {
            return Some(h);
        }
        let n = self.data_room();
        if n > 0 {
            return Some(self.data_segment(now, n, out));
        }
        if std::mem::take(&mut self.persist_due)
            && let Some(h) = self.forced_segment(now, out)
        {
            return Some(h);
        }
        if self.fin_ready() {
            let seq = self.snd_nxt;
            self.fin_seq = Some(seq);
            self.record_sent(now, seq, seq + 1);
            self.snd_nxt = seq + 1;
            return Some(self.header(seq, FIN | ACK));
        }
        if self.ack_now || (mode == Mode::Poll && self.ack_due) {
            return Some(self.header(self.snd_nxt, ACK));
        }
        None
    }

    fn syn_segment(&mut self, now: Instant, stats: &mut Stats) -> Header {
        let iss = self.iss;
        if self.snd_nxt == iss {
            self.record_sent(now, iss, iss + 1);
            self.snd_nxt = iss + 1;
        } else {
            self.retransmitted(now, iss, iss + 1, stats);
            self.rtx_next = iss + 1;
        }
        let flags = if self.state == State::SynReceived {
            SYN | ACK
        } else {
            SYN
        };
        let mut h = self.header(iss, flags);
        // Chapter 12 adds SACK-permitted and timestamps here.
        h.options.mss = Some(self.our_mss);
        // SACK-permitted and timestamps (chapter 12): offered in a SYN; in
        // a SYN-ACK only if the peer's SYN offered them too.
        h.options.sack_permitted = self.sack_ok;
        if self.ts_ok {
            let ecr = if flags & ACK != 0 { self.ts_recent } else { 0 };
            h.options.timestamps = Some((self.ts_now(), ecr));
        }
        // RFC 7323 2.2: the window scale goes in a SYN we start with, in
        // a SYN-ACK only if the peer's SYN had one; the window field of
        // either is not scaled.
        h.options.window_scale = match flags & ACK {
            0 => self.ws_offer,
            _ => self.ws_offer.filter(|_| self.ws_ok),
        };
        h.window = self.rx.window().min(65535) as u16;
        self.adv_edge = self.rcv_nxt + u32::from(h.window);
        h
    }

    /// One segment of the range waiting to be sent again, up to the next
    /// SACKed range; or, failing that, the rescue retransmission.
    fn retransmission(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
        stats: &mut Stats,
    ) -> Option<Header> {
        let room = self.seg_room();
        // Up to the next SACKed range after `s`, at most `to`.
        let stop = |s: Seq, to: Seq| {
            let sb = self.scoreboard.ranges().iter();
            let next = sb.map(|r| r.0).find(|&a| s.lt(a));
            next.map_or(to, |a| a.min(to))
        };
        let again = self.again_seq();
        let (seq, limit, rescue) = match (again, self.rtx_seq()) {
            (Some(s), _) => {
                // The range that holds `s`: the queue is in the order the
                // losses were found, not in sequence order.
                let holds = |r: &&(Seq, Seq)| r.0.le(s) && s.lt(r.1);
                let e = self.rtx_again.iter().find(holds).map(|r| r.1);
                (s, stop(s, e.unwrap_or(s)), false)
            }
            (None, Some(s)) => (s, stop(s, self.rtx_end), false),
            (None, None) => {
                let end = self.rescue_end()?;
                let start = Seq(end.0.wrapping_sub(room)).max(self.snd_una);
                (start, end, true)
            }
        };
        let span = limit - seq;
        let n = self.tx.copy_out(seq, span.min(room) as usize, out);
        let mut flags = ACK;
        let mut end = seq + n as u32;
        if self.fin_seq == Some(end) && end.lt(limit) {
            flags |= FIN;
            end += 1;
        }
        if seq == end {
            // Nothing left to send in that range (it was acknowledged).
            self.rtx_next = self.rtx_end;
            return None;
        }
        if n > 0 && (end == self.tx.end() || flags & FIN != 0) {
            flags |= PSH;
        }
        self.retransmitted(now, seq, end, stats);
        if rescue {
            // Once per recovery; HighRxt stays where it was.
            self.rescue_rxt = Some(self.recover);
            stats.tcp_rescue_retransmits += 1;
        } else if again.is_some() {
            // Off the queue of lost retransmissions: trim the range that
            // was sent from the entry that holds it, wherever it is in the
            // queue. Trimming only the front left an entry further back
            // unchanged, and the segment at SND.UNA went again and again
            // in the same instant (warstories-ch18.md).
            for r in self.rtx_again.iter_mut() {
                if r.0.le(seq) && seq.lt(r.1) {
                    r.0 = end.min(r.1);
                }
            }
            self.rtx_again.retain(|r| r.0.lt(r.1));
        } else {
            self.rtx_next = end;
        }
        if !rescue && self.in_fast_recovery && self.sack_ok {
            self.rtx_sent.push_back((seq, end, self.snd_nxt));
        }
        Some(self.header(seq, flags))
    }

    fn data_segment(
        &mut self,
        now: Instant,
        n: usize,
        out: &mut Vec<u8>,
    ) -> Header {
        let seq = self.snd_nxt;
        let n = self.tx.copy_out(seq, n.min(self.seg_room() as usize), out);
        let mut end = seq + n as u32;
        let mut flags = ACK;
        if end == self.tx.end() {
            // The application's data ends here for now (Linux sets PSH on
            // the last segment of a write, too).
            flags |= PSH;
            if self.fin_queued
                && matches!(
                    self.state,
                    State::FinWait1 | State::Closing | State::LastAck
                )
            {
                flags |= FIN;
                self.fin_seq = Some(end);
                end += 1;
            }
        }
        if (n as u32) < self.snd_mss {
            self.snd_sml = end; // Minshall: the last short segment
        }
        self.probe_end = None;
        self.record_sent(now, seq, end);
        self.snd_nxt = end;
        self.header(seq, flags)
    }

    /// What the persist timer sends: as much as the window takes, up to
    /// one segment, past Nagle and SWS avoidance (Linux's
    /// tcp_write_wakeup); into a zero window, one byte of new data
    /// (RFC 9293 3.8.6.1). The probe's byte is not counted as sent: if
    /// the window is still shut, the receiver drops it and its ACK
    /// restates the window; if the window has opened, its ACK covers the
    /// byte (`ack_field` takes that).
    fn forced_segment(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
    ) -> Option<Header> {
        if !self.sending()
            || !self.snd_nxt.lt(self.tx.end())
            || self.snd_nxt != self.snd_una
        {
            return None;
        }
        let unsent = self.tx.end() - self.snd_nxt;
        let n = unsent.min(self.usable()).min(self.snd_mss);
        if n > 0 {
            return Some(self.data_segment(now, n as usize, out));
        }
        let seq = self.snd_nxt;
        self.tx.copy_out(seq, 1, out);
        self.probe_end = Some(seq + 1);
        Some(self.header(seq, ACK))
    }

    /// A first transmission: record it and start the timer if it is not
    /// running (RFC 6298 5.1).
    fn record_sent(&mut self, now: Instant, seq: Seq, end: Seq) {
        self.sent.push_back(Sent {
            seq,
            end,
            at: now,
            retransmitted: false,
        });
        if self.rtx_deadline.is_none() {
            self.rtx_deadline = Some(now + self.rtt.rto());
        }
    }

    /// A retransmission of `seq..end`: Karn's rule marks every record it
    /// overlaps, so no RTT sample comes from them.
    fn retransmitted(
        &mut self,
        now: Instant,
        seq: Seq,
        end: Seq,
        stats: &mut Stats,
    ) {
        for s in self.sent.iter_mut() {
            if s.seq.lt(end) && seq.lt(s.end) {
                s.retransmitted = true;
            }
        }
        self.counters.retransmits += 1;
        stats.tcp_retransmits += 1;
        if self.rtx_deadline.is_none() {
            self.rtx_deadline = Some(now + self.rtt.rto());
        }
    }

    // ---- the application's calls (RFC 9293 3.10.2 to 3.10.6) ---------

    pub(crate) fn send(&mut self, data: &[u8]) -> Result<usize, Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let open = matches!(
            self.state,
            State::SynSent
                | State::SynReceived
                | State::Established
                | State::CloseWait
        );
        if !open || self.fin_queued {
            return Err(match self.state {
                State::Listen => Error::NotConnected,
                _ => Error::Closed,
            });
        }
        match self.tx.write(data) {
            0 if !data.is_empty() => Err(Error::WouldBlock),
            n => Ok(n),
        }
    }

    pub(crate) fn recv(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        if self.rx.readable() > 0 {
            let n = self.rx.read(buf);
            self.window_opened();
            return Ok(n);
        }
        if self.fin_received {
            return Ok(0);
        }
        if let Some(e) = self.error {
            return Err(e);
        }
        match self.state {
            State::Listen => Err(Error::NotConnected),
            State::Closed => Ok(0),
            _ => Err(Error::WouldBlock),
        }
    }

    /// Reading made room. Tell the peer (a window update) once the window
    /// we could offer is a segment larger than, and at least twice, the
    /// one it last heard of: the rule Linux's tcp_cleanup_rbuf follows.
    fn window_opened(&mut self) {
        let offered = self.offered();
        let now = self.window_now();
        let mss = match self.sws {
            true => self.rcv_mss(),
            false => u32::from(self.our_mss), // chapters 6 to 8
        };
        if self.state.receives_data()
            && now >= offered + mss
            && now >= 2 * offered
        {
            self.ack_due = true;
        }
    }

    /// CLOSE (3.10.4): no more data from us; FIN follows what is queued.
    pub(crate) fn shutdown(&mut self) {
        match self.state {
            State::Established => {
                self.fin_queued = true;
                self.set_state(State::FinWait1);
            }
            State::CloseWait => {
                self.fin_queued = true;
                self.set_state(State::LastAck);
            }
            State::SynSent | State::Listen => self.set_state(State::Closed),
            State::SynReceived => self.abort(),
            _ => {}
        }
    }

    /// ABORT (3.10.5): a RST to the peer, and the connection is gone.
    pub(crate) fn abort(&mut self) {
        let synced = self.state.is_synchronized()
            && !matches!(self.state, State::TimeWait);
        if synced || self.state == State::SynReceived {
            self.pending_rst = Some((self.snd_nxt, Some(self.rcv_nxt)));
        }
        self.set_state(State::Closed);
    }

    /// The application lets go of the socket: it is closed, and lives on
    /// only until the connection ends. Data received and never read is
    /// data lost: RFC 9293 3.6.1 (SHLD-3) and RFC 2525 2.17 want a RST
    /// then, not a FIN, and Linux sends one (TCPAbortOnClose).
    pub(crate) fn release(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        stats: &mut Stats,
    ) {
        self.owned = false;
        self.released = true;
        if cfg.close_rst && self.rx.readable() > 0 {
            stats.tcp_abort_on_close += 1;
            self.rx.discard();
            self.abort();
            return;
        }
        self.rx.discard();
        self.shutdown();
        if self.state == State::FinWait2 {
            // Already half-closed: do not wait for the peer forever.
            self.close_deadline = Some(now + cfg.fin_timeout);
        }
    }

    pub(crate) fn inject(&mut self, i: Inject) {
        self.injected.push_back(i);
    }

    /// A SYN for this connection while it is in TIME-WAIT. RFC 9293 MAY-2
    /// and RFC 6191 (without timestamps) let it open a new connection at
    /// once if its sequence number is beyond the old connection's last
    /// one. The new ISS must lie beyond anything we sent: Linux uses the
    /// old SND.NXT + 65535 + 2 (tcp_timewait_state_process), so do we.
    /// Returns that ISS, and the old connection is gone. MAY-2's second
    /// condition (back to TIME-WAIT if the SYN was an old duplicate) is
    /// not kept, by Linux either.
    pub(crate) fn tw_reuse(
        &mut self,
        cfg: &TcpConfig,
        h: &Header,
    ) -> Option<Seq> {
        let fresh = h.has(SYN) && !h.has(ACK) && !h.has(RST);
        if !cfg.tw_reuse
            || self.state != State::TimeWait
            || !fresh
            || !h.seq.gt(self.rcv_nxt)
        {
            return None;
        }
        self.set_state(State::Closed);
        Some(self.snd_nxt + 65535 + 2)
    }

    /// What TIME-WAIT keeps of this connection, when the stack moves it
    /// to its own table (tcp/timewait.rs). The deadline is the one
    /// TIME-WAIT began with, however long the application held on.
    pub(crate) fn time_wait(&self, now: Instant, cfg: &TcpConfig) -> TimeWait {
        let rcv_wnd = self.rcv_wnd();
        TimeWait {
            snd_nxt: self.snd_nxt,
            rcv_nxt: self.rcv_nxt,
            window: (rcv_wnd >> self.rcv_wscale).min(65535) as u16,
            rcv_wnd,
            stamps: self.ts_ok.then_some(TwStamps {
                offset: self.ts_offset,
                recent: self.ts_recent,
                recent_at: self.ts_recent_at,
            }),
            deadline: self.close_deadline.unwrap_or(now + cfg.time_wait),
            last_limited: self.last_oow_ack,
        }
    }

    pub(crate) fn info(&self) -> TcpInfo {
        let (ooo, _) = self.rx.out_of_order();
        TcpInfo {
            state: self.state,
            local: self.local,
            remote: self.remote,
            iss: self.iss,
            irs: self.irs,
            snd_una: self.snd_una,
            snd_nxt: self.snd_nxt,
            snd_wnd: self.snd_wnd,
            rcv_nxt: self.rcv_nxt,
            rcv_wnd: self.window_now(),
            snd_mss: self.snd_mss,
            srtt: self.rtt.srtt(),
            rttvar: self.rtt.rttvar(),
            rto: self.rtt.rto(),
            backoff: self.rtt.backoff(),
            cc: self.cc.name(),
            cwnd: self.cc.cwnd(),
            ssthresh: self.cc.ssthresh(),
            in_recovery: self.in_fast_recovery,
            sacked: self.scoreboard.sacked(),
            sack: self.sack_ok && self.state.is_synchronized(),
            timestamps: self.ts_ok && self.state.is_synchronized(),
            unacked: self.snd_nxt - self.snd_una,
            unsent: (self.tx.end() - self.snd_nxt.min(self.tx.end())) as usize,
            unread: self.rx.readable(),
            out_of_order: ooo,
            counters: self.counters,
            wscale: self.ws_ok.then_some((self.snd_wscale, self.rcv_wscale)),
            nodelay: self.nodelay,
        }
    }

    /// TCP_NODELAY: RFC 9293 MUST-17 asks for a way to turn Nagle off on
    /// each connection.
    pub(crate) fn set_nodelay(&mut self, on: bool) {
        self.nodelay = on;
    }
}
