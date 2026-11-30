//! TIME-WAIT in a table of its own (chapter 16).
//!
//! A connection in TIME-WAIT has nothing left to send or to read; all it
//! still does is answer a retransmitted FIN, refuse old duplicates and
//! let a new SYN take its place. Linux keeps such a connection as a small
//! `inet_timewait_sock` instead of the full socket, handles its segments
//! in `tcp_timewait_state_process()` (net/ipv4/tcp_minisocks.c at v7.0)
//! and stops creating them past `net.ipv4.tcp_max_tw_buckets`
//! (`inet_twsk_alloc()` in net/ipv4/inet_timewait_sock.c returns NULL and
//! `tcp_time_wait()` closes the socket at once, TCPTimeWaitOverflow).
//! rnet does the same: once the application has let go of a socket in
//! TIME-WAIT and it owes no segment, the stack swaps it for a
//! `TimeWait` of a few dozen bytes, kept by its four-tuple, and frees the
//! socket and its buffers.

use super::seq::Seq;
use super::state::State;
use super::tcb::{Counters, PAWS_IDLE, TcpInfo};
use crate::config::TcpConfig;
use crate::stats::Stats;
use crate::tcp::segment::{ACK, FIN, Header, RST, SYN};
use crate::time::{Duration, Instant};
use std::net::SocketAddrV4;

/// Timestamps of a connection that negotiated them (RFC 7323).
#[derive(Debug, Clone, Copy)]
pub(crate) struct TwStamps {
    /// This connection's TSval offset: TSval = milliseconds + offset.
    pub offset: u32,
    /// TS.Recent, the peer's timestamp to echo, and when it was taken.
    pub recent: u32,
    pub recent_at: Option<Instant>,
}

/// What a connection in TIME-WAIT still knows.
#[derive(Debug, Clone)]
pub(crate) struct TimeWait {
    pub snd_nxt: Seq,
    pub rcv_nxt: Seq,
    /// The window field of our last ACK, and the window it stands for.
    pub window: u16,
    pub rcv_wnd: u32,
    pub stamps: Option<TwStamps>,
    pub deadline: Instant,
    /// The last ACK sent for a segment that carried nothing, for the
    /// rate limit (Linux: tcp_timewait_check_oow_rate_limit).
    pub last_limited: Option<Instant>,
}

/// What the stack does with a segment for a connection in TIME-WAIT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TwVerdict {
    Nothing,
    /// Send `TimeWait::ack`.
    Ack,
    /// The connection is over (an accepted RST).
    Close,
    /// RFC 793's answer to a SYN in the window: a RST, and close.
    Reset,
}

fn ts_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

impl TimeWait {
    /// RFC 9293 3.10.7.4, for TIME-WAIT only, in the order of its steps,
    /// with PAWS (RFC 7323 5.3) and RFC 5961's checks where `cfg.rfc5961`
    /// asks for them. A SYN that may reuse the connection (`reuse`) is
    /// the stack's to check first. Moves `deadline` when a FIN arrives
    /// again: "Acknowledge it, and restart the 2 MSL timeout".
    pub fn input(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        h: &Header,
        data_len: usize,
        stats: &mut Stats,
    ) -> TwVerdict {
        let seg_len = h.seg_len(data_len);
        let rst = h.has(RST);
        if let (Some(t), Some((val, _))) = (self.stamps, h.options.timestamps) {
            let valid = t.recent_at.is_none_or(|at| now.since(at) < PAWS_IDLE);
            if !rst && valid && ts_before(val, t.recent) {
                stats.tcp_paws_rejected += 1;
                return self.limited(now, cfg, stats);
            }
        }
        if !self.acceptable(h.seq, seg_len) {
            stats.tcp_out_of_window += 1;
            if rst {
                return TwVerdict::Nothing; // RFC 5961 3.2
            }
            // The peer's FIN again (it ends at RCV.NXT): echo its
            // timestamp, as for any copy of data we already have.
            if seg_len > 0 && h.seq + seg_len == self.rcv_nxt {
                self.take_stamp(now, h);
            }
            if h.has(FIN) {
                self.deadline = now + cfg.time_wait;
            }
            if seg_len == 0 || h.has(SYN) {
                return self.limited(now, cfg, stats);
            }
            return TwVerdict::Ack;
        }
        if h.seq.le(self.rcv_nxt) {
            self.take_stamp(now, h);
        }
        if rst {
            if cfg.rfc5961 && h.seq != self.rcv_nxt {
                return self.challenge(now, cfg, stats);
            }
            // RFC 1337's F1 keeps TIME-WAIT; RFC 9293 and Linux close.
            return if cfg.rfc1337 {
                TwVerdict::Nothing
            } else {
                TwVerdict::Close
            };
        }
        if h.has(SYN) {
            if cfg.rfc5961 {
                return self.challenge(now, cfg, stats); // RFC 5961 4.2
            }
            return TwVerdict::Reset;
        }
        if !h.has(ACK) {
            return TwVerdict::Nothing;
        }
        // An ACK of something we never sent: "send an ACK, drop the
        // segment". Nothing else of ours is outstanding.
        if h.ack.gt(self.snd_nxt) {
            return self.limited(now, cfg, stats);
        }
        // Text after the peer's FIN cannot be taken (3.10.7.4, seventh
        // step: "Ignore the segment text"); a FIN in the window is the
        // peer's FIN again. Both are ACKed; a bare ACK needs nothing.
        if h.has(FIN) {
            self.deadline = now + cfg.time_wait;
        }
        if seg_len > 0 {
            TwVerdict::Ack
        } else {
            TwVerdict::Nothing
        }
    }

    /// The RCV.NXT test of RFC 9293 3.10.7.4's first step, with the
    /// window of our last ACK.
    fn acceptable(&self, seq: Seq, seg_len: u32) -> bool {
        let end = self.rcv_nxt + self.rcv_wnd;
        match (seg_len, self.rcv_wnd) {
            (0, 0) => seq == self.rcv_nxt,
            (0, _) => seq.in_range(self.rcv_nxt, end),
            (_, 0) => false,
            _ => {
                seq.in_range(self.rcv_nxt, end)
                    || (seq + (seg_len - 1)).in_range(self.rcv_nxt, end)
            }
        }
    }

    fn take_stamp(&mut self, now: Instant, h: &Header) {
        if let (Some(t), Some((val, _))) =
            (self.stamps.as_mut(), h.options.timestamps)
            && !ts_before(val, t.recent)
        {
            t.recent = val;
            t.recent_at = Some(now);
        }
    }

    /// An ACK for a segment that carried nothing: at most one per
    /// `oow_ack_interval`, so that two confused stacks cannot ACK each
    /// other forever.
    fn limited(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        stats: &mut Stats,
    ) -> TwVerdict {
        if let Some(t) = self.last_limited
            && now.since(t) < cfg.oow_ack_interval
        {
            stats.tcp_oow_acks_suppressed += 1;
            return TwVerdict::Nothing;
        }
        self.last_limited = Some(now);
        TwVerdict::Ack
    }

    /// RFC 5961's challenge ACK, under the same limit as the others.
    fn challenge(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        stats: &mut Stats,
    ) -> TwVerdict {
        let v = self.limited(now, cfg, stats);
        if v == TwVerdict::Ack {
            stats.tcp_challenge_acks += 1;
        } else {
            stats.tcp_challenge_acks_suppressed += 1;
        }
        v
    }

    /// The ACK a connection in TIME-WAIT sends: SND.NXT, RCV.NXT, the
    /// window it last offered, and timestamps if they were negotiated.
    pub fn ack(&self, now: Instant, ports: (u16, u16)) -> Header {
        let mut h = Header {
            src_port: ports.0,
            dst_port: ports.1,
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            flags: ACK,
            window: self.window,
            ..Header::default()
        };
        if let Some(t) = self.stamps {
            let ms = (now.micros() / 1000) as u32;
            h.options.timestamps = Some((ms.wrapping_add(t.offset), t.recent));
        }
        h
    }

    /// RFC 793's RST for a SYN in the window (`rfc5961` off).
    pub fn reset(&self, ports: (u16, u16)) -> Header {
        Header {
            src_port: ports.0,
            dst_port: ports.1,
            seq: self.snd_nxt,
            flags: RST,
            ..Header::default()
        }
    }

    /// What `tcp_sockets` lists for it (`ss -ta` lists TIME-WAIT too).
    pub fn info(&self, local: SocketAddrV4, remote: SocketAddrV4) -> TcpInfo {
        TcpInfo {
            state: State::TimeWait,
            local,
            remote,
            iss: Seq(0),
            irs: Seq(0),
            snd_una: self.snd_nxt,
            snd_nxt: self.snd_nxt,
            snd_wnd: 0,
            rcv_nxt: self.rcv_nxt,
            rcv_wnd: self.rcv_wnd,
            snd_mss: 0,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: Duration::ZERO,
            backoff: 0,
            cc: "-",
            cwnd: 0,
            ssthresh: 0,
            in_recovery: false,
            sacked: 0,
            sack: false,
            timestamps: self.stamps.is_some(),
            unacked: 0,
            unsent: 0,
            unread: 0,
            out_of_order: 0,
            counters: Counters::default(),
            wscale: None,
            nodelay: false,
        }
    }

    /// RFC 9293 MAY-2, RFC 6191: a SYN beyond the old connection's last
    /// sequence number may open a new connection at once, with an ISS
    /// beyond anything we sent (Linux: SND.NXT + 65535 + 2).
    pub fn reuse(&self, cfg: &TcpConfig, h: &Header) -> Option<Seq> {
        let fresh = h.has(SYN) && !h.has(ACK) && !h.has(RST);
        (cfg.tw_reuse && fresh && h.seq.gt(self.rcv_nxt))
            .then(|| self.snd_nxt + 65535 + 2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_small() {
        // What TIME-WAIT costs per connection, against a full TcpSocket
        // (and its buffers, which are not counted here).
        let entry = std::mem::size_of::<TimeWait>();
        let socket = std::mem::size_of::<super::super::tcb::TcpSocket>();
        println!("TimeWait {entry} bytes, TcpSocket {socket} bytes");
        assert!(entry <= 80, "{entry}");
    }
}
