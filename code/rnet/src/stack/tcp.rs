//! TCP's half of the stack: finding the socket a segment belongs to,
//! creating connections from a listener's SYNs, answering segments for
//! which there is no socket, the socket calls, and turning what each
//! `TcpSocket` wants to send into IP packets.

use super::Stack;
use crate::Tx;
use crate::ipv4::{self, Ipv4Header};
use crate::socket::{Error, Handle, TcpHandle};
use crate::tcp::segment::{self, ACK, Header, RST};
use crate::tcp::tcb::Mode;
use crate::tcp::timewait::TwVerdict;
use crate::tcp::{
    FourTuple, Inject, Seq, State, SynCookies, TcpInfo, TcpSocket,
};
use crate::time::{Duration, Instant, earliest};
use crate::trace::{Dir, TraceLine};
use crate::wire::be32;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Segments one socket may send per call: more than a 64 KiB window
/// holds, so the limit only matters if something is wrong.
const MAX_BURST: usize = 256;

/// ACKs on a listener are checked for a cookie this long after it last
/// sent one (Linux's TCP_SYNCOOKIE_VALID: two minutes).
const COOKIE_LIFE: Duration = Duration::from_secs(120);

impl Stack {
    // ---- receive path ------------------------------------------------

    pub(super) fn tcp_input<T: Tx>(
        &mut self,
        now: Instant,
        ip: &Ipv4Header,
        payload: &[u8],
        broadcast: bool,
        tx: &mut T,
    ) {
        self.tcp.now = now;
        self.stats.tcp_rx += 1;
        // RFC 1122 4.2.3.10: segments to a broadcast address are dropped.
        if broadcast {
            self.stats.tcp_bad += 1;
            return;
        }
        let Ok((h, data)) = Header::parse_checked(payload, ip.src, ip.dst)
        else {
            self.stats.tcp_bad += 1;
            return;
        };
        let local = SocketAddrV4::new(ip.dst, h.dst_port);
        let remote = SocketAddrV4::new(ip.src, h.src_port);
        // RFC 9293 3.10.7.1: a CLOSED connection has no TCB, even while
        // the application still holds the handle (a RST ended it): the
        // segment goes to the listener or draws a RST, as in Linux,
        // which unhashes the socket when it is reset (tcp_done).
        let live = |hd: &Handle| {
            self.tcp
                .sockets
                .get(*hd)
                .is_some_and(|s| s.state != State::Closed)
        };
        if let Some(&hd) =
            self.tcp.conns.get(&(local, remote)).filter(|hd| live(hd))
        {
            // RFC 9293 MAY-2, RFC 6191: a new SYN may end TIME-WAIT early
            // and start the next connection, with an ISS beyond anything
            // the old one used (chapter 10).
            let listener = self.tcp.listeners.get(&h.dst_port).copied();
            let cfg = &self.cfg.tcp;
            if let (Some(l), Some(s)) = (listener, self.tcp.sockets.get_mut(hd))
                && let Some(iss) = s.tw_reuse(cfg, &h)
            {
                self.stats.tcp_tw_reused += 1;
                self.tcp.conns.remove(&(local, remote));
                self.tcp_reap(hd);
                let tuple = (local, remote);
                let seg = (&h, data);
                self.tcp_listen_input(now, l, tuple, seg, Some(iss), tx);
                return;
            }
            if let Some(s) = self.tcp.sockets.get_mut(hd) {
                s.input(now, &self.cfg.tcp, &h, data, &mut self.stats);
            }
            self.tcp_after(now, hd, Mode::Receive, tx);
            return;
        }
        if self.tcp.tw.contains_key(&(local, remote)) {
            self.tcp_tw_input(now, (local, remote), (&h, data), tx);
            return;
        }
        if let Some(&l) = self.tcp.listeners.get(&h.dst_port) {
            let seg = (&h, data);
            self.tcp_listen_input(now, l, (local, remote), seg, None, tx);
            return;
        }
        self.stats.tcp_no_socket += 1;
        self.tcp_reset(now, tx, (local, remote), &h, data.len());
    }

    /// A segment for a connection in TIME-WAIT (tcp/timewait.rs). A SYN
    /// that may reuse it goes to the listener (RFC 6191, chapter 10).
    fn tcp_tw_input<T: Tx>(
        &mut self,
        now: Instant,
        tuple: FourTuple,
        (h, data): (&Header, &[u8]),
        tx: &mut T,
    ) {
        let cfg = &self.cfg.tcp;
        let listener = self.tcp.listeners.get(&h.dst_port).copied();
        let Some(tw) = self.tcp.tw.get_mut(&tuple) else {
            return;
        };
        if let Some(l) = listener
            && let Some(iss) = tw.reuse(cfg, h)
        {
            self.stats.tcp_tw_reused += 1;
            self.tcp_tw_remove(tuple);
            self.tcp_listen_input(now, l, tuple, (h, data), Some(iss), tx);
            return;
        }
        let before = tw.deadline;
        let verdict = tw.input(now, cfg, h, data.len(), &mut self.stats);
        let ports = (tuple.0.port(), tuple.1.port());
        let reply = match verdict {
            TwVerdict::Ack => Some(tw.ack(now, ports)),
            TwVerdict::Reset => Some(tw.reset(ports)),
            TwVerdict::Nothing | TwVerdict::Close => None,
        };
        let after = tw.deadline;
        if after != before {
            self.tcp.tw_queue.remove(&(before, tuple));
            self.tcp.tw_queue.insert((after, tuple));
        }
        if let Some(r) = reply {
            if verdict == TwVerdict::Reset {
                self.stats.tcp_rst_tx += 1;
            }
            self.tcp_transmit(now, tx, *tuple.1.ip(), &r, &[]);
        }
        if matches!(verdict, TwVerdict::Close | TwVerdict::Reset) {
            self.tcp_tw_remove(tuple);
            self.tcp_trace_state(now, tuple, State::TimeWait, State::Closed);
        }
    }

    /// Forgets a connection in TIME-WAIT.
    fn tcp_tw_remove(&mut self, tuple: FourTuple) {
        let tcp = &mut self.tcp;
        if let Some(tw) = tcp.tw.remove(&tuple) {
            tcp.tw_queue.remove(&(tw.deadline, tuple));
            let port = tuple.0.port();
            if let Some(n) = tcp.tw_ports.get_mut(&port) {
                *n -= 1;
                if *n == 0 {
                    tcp.tw_ports.remove(&port);
                }
            }
        }
    }

    /// Ends the TIME-WAITs whose time is up: the first entries of the
    /// deadline queue, never a walk over the table.
    fn tcp_tw_expire(&mut self, now: Instant) {
        while let Some(&(at, tuple)) = self.tcp.tw_queue.first() {
            if at > now {
                break;
            }
            self.tcp_tw_remove(tuple);
            self.tcp_trace_state(now, tuple, State::TimeWait, State::Closed);
        }
    }

    /// The trace line for a state change, as tcpdump-like text.
    fn tcp_trace_state(
        &mut self,
        now: Instant,
        (local, remote): FourTuple,
        from: State,
        to: State,
    ) {
        if self.cfg.trace > 0 {
            let text = format!(
                "{}.{} > {}.{}: {from} -> {to}",
                local.ip(),
                local.port(),
                remote.ip(),
                remote.port()
            );
            self.trace.push(TraceLine {
                at: now,
                dir: Dir::Event,
                text,
            });
        }
    }

    /// RFC 9293 3.10.7.2: a segment for a listening socket. `iss`: the
    /// ISS to use instead of a fresh one (a SYN that ended TIME-WAIT).
    fn tcp_listen_input<T: Tx>(
        &mut self,
        now: Instant,
        l: Handle,
        (local, remote): (SocketAddrV4, SocketAddrV4),
        (h, data): (&Header, &[u8]),
        iss: Option<Seq>,
        tx: &mut T,
    ) {
        if h.has(RST) {
            return;
        }
        if h.has(ACK) {
            if !h.has(segment::SYN)
                && self.tcp_cookie_ack(now, l, (local, remote), h, data, tx)
            {
                return;
            }
            // An ACK here acknowledges nothing we sent: RST, SEQ=SEG.ACK.
            self.tcp_reset(now, tx, (local, remote), h, 0);
            return;
        }
        if !h.has(segment::SYN) {
            return;
        }
        let Some(ls) = self.tcp.sockets.get(l) else {
            return;
        };
        let (backlog, queued) = (ls.backlog, ls.accept_queue.len());
        // Half-open and established connections both count (chapter 6).
        let waiting = self.tcp.children.get(&l).copied().unwrap_or(0);
        if queued >= backlog {
            // The application is not accepting: a cookie would only make
            // one more connection it does not take (Linux's
            // sk_acceptq_is_full, ListenOverflows).
            self.stats.tcp_listen_overflows += 1;
            self.stats.tcp_listen_drops += 1;
            return;
        }
        let cookie = match self.cfg.tcp.syn_cookies {
            SynCookies::Off => false,
            SynCookies::Overflow => waiting >= backlog,
            SynCookies::Always => true,
        };
        if cookie && iss.is_none() {
            self.tcp_syn_cookie(now, l, (local, remote), h, tx);
            return;
        }
        if waiting >= backlog {
            // A full queue drops the SYN; the peer will send it again.
            self.stats.tcp_listen_drops += 1;
            return;
        }
        let iss = iss.unwrap_or_else(|| self.tcp.isn.isn(now, local, remote));
        let s = TcpSocket::from_syn(&self.cfg, local, remote, l, h, iss);
        let Some(hd) = self.tcp.sockets.insert(s) else {
            self.stats.tcp_listen_drops += 1;
            return;
        };
        *self.tcp.children.entry(l).or_insert(0) += 1;
        self.tcp.conns.insert((local, remote), hd);
        self.stats.tcp_passive_opens += 1;
        self.tcp_after(now, hd, Mode::Receive, tx);
    }

    /// Answers a SYN with a SYN cookie (RFC 4987 3.6): a SYN-ACK whose
    /// ISS encodes the connection, and nothing kept.
    fn tcp_syn_cookie<T: Tx>(
        &mut self,
        now: Instant,
        l: Handle,
        tuple: (SocketAddrV4, SocketAddrV4),
        syn: &Header,
        tx: &mut T,
    ) {
        let mss = syn.options.mss.unwrap_or(536);
        let jar = &self.tcp.cookies;
        let (iss, mss) = jar.make(now, tuple.0, tuple.1, syn.seq, mss);
        let mut syn = *syn;
        syn.options.mss = Some(mss);
        let h = TcpSocket::cookie_syn_ack(&self.cfg, tuple, l, &syn, iss, now);
        if let Some(ls) = self.tcp.sockets.get_mut(l) {
            ls.last_cookie = Some(now);
        }
        self.stats.tcp_syncookies_sent += 1;
        self.tcp_transmit(now, tx, *tuple.1.ip(), &h, &[]);
    }

    /// An ACK on a listener that may complete a handshake answered with a
    /// cookie: true if it did, and the connection now exists.
    fn tcp_cookie_ack<T: Tx>(
        &mut self,
        now: Instant,
        l: Handle,
        tuple: (SocketAddrV4, SocketAddrV4),
        h: &Header,
        data: &[u8],
        tx: &mut T,
    ) -> bool {
        let Some(ls) = self.tcp.sockets.get(l) else {
            return false;
        };
        // Only while cookies are in use (Linux: two minutes after the
        // last one); otherwise a lone ACK is answered with a RST.
        let recent = ls.last_cookie.is_some_and(|t| now.since(t) < COOKIE_LIFE);
        if self.cfg.tcp.syn_cookies == SynCookies::Off || !recent {
            return false;
        }
        let (backlog, queued) = (ls.backlog, ls.accept_queue.len());
        let jar = &self.tcp.cookies;
        let Some(mss) = jar.check(now, tuple.0, tuple.1, h.seq, h.ack) else {
            self.stats.tcp_syncookies_failed += 1;
            return false;
        };
        self.stats.tcp_syncookies_recv += 1;
        if queued >= backlog {
            // Dropped, as Linux drops it; the client's next segment (or
            // its data's retransmission) tries again.
            self.stats.tcp_listen_overflows += 1;
            self.stats.tcp_listen_drops += 1;
            return true;
        }
        let s = TcpSocket::from_cookie(&self.cfg, tuple, l, h, mss);
        let Some(hd) = self.tcp.sockets.insert(s) else {
            self.stats.tcp_listen_drops += 1;
            return true;
        };
        *self.tcp.children.entry(l).or_insert(0) += 1;
        self.tcp.conns.insert(tuple, hd);
        self.stats.tcp_passive_opens += 1;
        if let Some(s) = self.tcp.sockets.get_mut(hd) {
            s.input(now, &self.cfg.tcp, h, data, &mut self.stats);
        }
        self.tcp_after(now, hd, Mode::Receive, tx);
        true
    }

    /// RFC 9293 3.10.7.1: the answer to a segment no connection wants. A
    /// RST is never answered.
    fn tcp_reset<T: Tx>(
        &mut self,
        now: Instant,
        tx: &mut T,
        (local, remote): (SocketAddrV4, SocketAddrV4),
        h: &Header,
        data_len: usize,
    ) {
        if h.has(RST) {
            return;
        }
        let mut r = Header {
            src_port: local.port(),
            dst_port: remote.port(),
            flags: RST,
            ..Header::default()
        };
        if h.has(ACK) {
            r.seq = h.ack;
        } else {
            r.ack = h.seq + h.seg_len(data_len);
            r.flags |= ACK;
        }
        self.stats.tcp_rst_tx += 1;
        self.tcp_transmit(now, tx, *remote.ip(), &r, &[]);
    }

    /// An ICMP error quoting a segment we sent to `dst`.
    pub(super) fn tcp_icmp_error(
        &mut self,
        dst: Ipv4Addr,
        l4: &[u8],
        e: Error,
    ) {
        let (Some(ports), Some(seq)) = (be32(l4, 0), be32(l4, 4)) else {
            return;
        };
        let local = SocketAddrV4::new(self.cfg.ip, (ports >> 16) as u16);
        let remote = SocketAddrV4::new(dst, ports as u16);
        let Some(&hd) = self.tcp.conns.get(&(local, remote)) else {
            return;
        };
        if let Some(s) = self.tcp.sockets.get_mut(hd)
            && s.icmp_error(e, Seq(seq))
        {
            self.stats.tcp_icmp_errors += 1;
        }
        self.tcp_schedule(hd);
    }

    // ---- timers and output -------------------------------------------

    pub(super) fn tcp_poll<T: Tx>(&mut self, now: Instant, tx: &mut T) {
        self.tcp.now = now;
        self.tcp_tw_expire(now);
        // Chapter 16: visit only the sockets that are ready (something to
        // send, a change to report) and those whose deadline has come,
        // not every socket the stack holds. The ready ones go first, in
        // the order they became ready.
        let tcp = &mut self.tcp;
        let mut visit = std::mem::take(&mut tcp.visit);
        visit.clear();
        std::mem::swap(&mut visit, &mut tcp.ready);
        while let Some(&(at, hd)) = tcp.timers.first() {
            if at > now {
                break;
            }
            tcp.timers.pop_first();
            tcp.sched_ops[1] += 1;
            let Some(s) = tcp.sockets.get_mut(hd) else {
                continue;
            };
            s.sched = None;
            match s.poll_at() {
                // Its timer moved later since it was filed: file it again
                // under the real deadline.
                Some(t) if t > now => {
                    s.sched = Some(t);
                    tcp.timers.insert((t, hd));
                    tcp.sched_ops[1] += 1;
                }
                None => {}
                Some(_) if !s.queued => {
                    s.queued = true;
                    visit.push(hd);
                }
                Some(_) => {}
            }
        }
        let mut full = None;
        for &hd in &visit {
            // The sockets from here on find the device's queue full.
            if full.is_none() && tx.room() == 0 {
                full = Some(self.tcp.ready.len());
            }
            let tcp = &mut self.tcp;
            if let Some(s) = tcp.sockets.get_mut(hd) {
                s.queued = false;
                // Ready or due a moment ago, maybe not any more. A closed
                // socket nobody holds is not idle (tcp_after frees it,
                // or moves it to the TIME-WAIT table), nor is one whose
                // next output pass arms the persist timer (data queued
                // into a zero window: warstories-ch18.md, story 10).
                let idle = !s.needs_iss()
                    && s.transitions.is_empty()
                    && (s.owned
                        || !matches!(s.state, State::Closed | State::TimeWait))
                    && !s.persist_unarmed()
                    && s.poll_at().is_none_or(|t| t > now)
                    && !s.output_ready(Mode::Poll);
                if idle {
                    self.tcp_schedule(hd);
                    continue;
                }
                if s.rto_due(now)
                    && let Some(hop) = self.routes.next_hop(*s.remote.ip())
                    && self.arp.is_pending(hop)
                {
                    s.defer_rto(now);
                }
                s.on_timer(now, &self.cfg.tcp, &mut self.stats);
                if s.needs_iss() {
                    s.set_iss(tcp.isn.isn(now, s.local, s.remote));
                }
            }
            self.tcp_after(now, hd, Mode::Poll, tx);
        }
        // Those that found the queue full go first next time, ahead of
        // the ones that filled it, so that the same sockets are not left
        // waiting turn after turn (with 50 connections fetching 16 KiB
        // files, p99 was 600 ms with no segment lost: warstories-ch16.md,
        // story 3).
        if let Some(k) = full {
            self.tcp.ready.rotate_left(k);
        }
        self.tcp.visit = visit;
    }

    /// The next time `tcp_poll` has work: now if a socket is ready, else
    /// the first deadline, of a socket or of a TIME-WAIT. It may be early
    /// (a timer that moved later since it was filed): the poll then files
    /// that socket again and finds nothing to do.
    pub(super) fn tcp_poll_at(&self) -> Option<Instant> {
        if !self.tcp.ready.is_empty() {
            return Some(Instant::ZERO);
        }
        let socket = self.tcp.timers.first().map(|&(t, _)| t);
        earliest(socket, self.tcp.tw_queue.first().map(|&(t, _)| t))
    }

    /// Files a socket where the next poll will find it: in the ready
    /// queue if it has something to do now, in the timer index under its
    /// next deadline. Called after anything that may change either.
    fn tcp_schedule(&mut self, hd: Handle) {
        let tcp = &mut self.tcp;
        tcp.sched_ops[0] += 1;
        let Some(s) = tcp.sockets.get_mut(hd) else {
            return;
        };
        // A timer that moves later (the RTO, which every ACK restarts) or
        // stops leaves the index alone: when its old entry comes up, the
        // socket is filed again or dropped. Only an earlier deadline
        // costs an index operation, and most segments bring none.
        if let Some(t) = s.poll_at()
            && s.sched.is_none_or(|f| t < f)
        {
            if let Some(f) = s.sched {
                tcp.timers.remove(&(f, hd));
                tcp.sched_ops[1] += 1;
            }
            tcp.timers.insert((t, hd));
            tcp.sched_ops[1] += 1;
            s.sched = Some(t);
        }
        if s.queued {
            return; // in line already: the poll will look at it
        }
        let busy = s.needs_iss()
            || !s.transitions.is_empty()
            || (!s.owned && matches!(s.state, State::Closed | State::TimeWait))
            || s.persist_unarmed()
            || s.output_ready(Mode::Poll);
        if busy {
            s.queued = true;
            tcp.ready.push(hd);
            tcp.sched_ops[2] += 1;
        }
    }

    /// After a socket's state may have changed: trace its transitions,
    /// queue a new connection for accept, send what it has to send, and
    /// free it if it is closed and nobody holds it.
    fn tcp_after<T: Tx>(
        &mut self,
        now: Instant,
        hd: Handle,
        mode: Mode,
        tx: &mut T,
    ) {
        let Some(s) = self.tcp.sockets.get_mut(hd) else {
            return;
        };
        let moves = std::mem::take(&mut s.transitions);
        let (local, remote, parent) = (s.local, s.remote, s.parent);
        // Chapter 13: a segment or a state change may let a task go on.
        if mode == Mode::Receive || !moves.is_empty() {
            self.tcp_event(hd);
        }
        for (from, to) in moves {
            self.tcp_trace_state(now, (local, remote), from, to);
            if from == State::SynReceived
                && to == State::Established
                && let Some(l) = parent
            {
                self.tcp_queue_accept(l, hd);
            }
        }
        self.tcp_flush(now, hd, mode, tx);
        self.tcp_reap(hd);
        self.tcp_schedule(hd);
    }

    fn tcp_queue_accept(&mut self, l: Handle, child: Handle) {
        let listening = self
            .tcp
            .sockets
            .get(l)
            .is_some_and(|s| s.state == State::Listen);
        if listening && let Some(ls) = self.tcp.sockets.get_mut(l) {
            ls.accept_queue.push_back(child);
            self.tcp_event(l);
        } else if let Some(c) = self.tcp.sockets.get_mut(child) {
            // The listener is gone: nobody will ever accept this one.
            c.abort();
            self.tcp_schedule(child);
        }
    }

    fn tcp_flush<T: Tx>(
        &mut self,
        now: Instant,
        hd: Handle,
        mode: Mode,
        tx: &mut T,
    ) {
        let mut data = std::mem::take(&mut self.tcp.scratch);
        for _ in 0..MAX_BURST {
            // The device's queue is full: what is left waits for the next
            // poll, after a flush (a segment dropped here would cost a
            // retransmission and a congestion window cut).
            if tx.room() == 0 {
                self.stats.tcp_tx_queue_full += 1;
                break;
            }
            let Some(s) = self.tcp.sockets.get_mut(hd) else {
                break;
            };
            let Some(h) = s.next_segment(now, mode, &mut data, &mut self.stats)
            else {
                break;
            };
            let dst = *s.remote.ip();
            self.tcp_transmit(now, tx, dst, &h, &data);
        }
        self.tcp.scratch = data;
    }

    fn tcp_transmit<T: Tx>(
        &mut self,
        now: Instant,
        tx: &mut T,
        dst: Ipv4Addr,
        h: &Header,
        data: &[u8],
    ) {
        let src = self.cfg.ip;
        let len = segment::segment_len(&h.options, data.len());
        let (ttl, proto) = (self.cfg.ipv4.ttl, ipv4::PROTO_TCP);
        let sent = self.send_ip(now, tx, dst, proto, ttl, len, |b| {
            segment::write(b, h, src, dst, data)
        });
        if sent.is_ok() {
            self.stats.tcp_tx += 1;
        }
    }

    /// Frees a socket that is CLOSED and not held by the application, and
    /// swaps one in TIME-WAIT that owes nothing for an entry in the
    /// TIME-WAIT table (tcp/timewait.rs), or for nothing past the cap.
    fn tcp_reap(&mut self, hd: Handle) {
        let Some(s) = self.tcp.sockets.get(hd) else {
            return;
        };
        let closed = s.state == State::Closed && !s.owned;
        let tw = s.state == State::TimeWait
            && !s.owned
            && !s.output_ready(Mode::Poll);
        if !closed && !tw {
            return;
        }
        let entry = tw.then(|| s.time_wait(self.tcp.now, &self.cfg.tcp));
        if let Some(s) = self.tcp.sockets.remove(hd) {
            let tcp = &mut self.tcp;
            // Its place in the ready queue, if it has one, goes stale.
            if let Some(t) = s.sched {
                tcp.timers.remove(&(t, hd));
                tcp.sched_ops[1] += 1;
            }
            let tuple = (s.local, s.remote);
            if let Some(e) = entry {
                if tcp.tw.len() >= self.cfg.tcp.max_time_wait {
                    // Linux: "TCP: time wait bucket table overflow".
                    self.stats.tcp_tw_overflow += 1;
                    let now = self.tcp.now;
                    self.tcp_trace_state(
                        now,
                        tuple,
                        State::TimeWait,
                        State::Closed,
                    );
                } else {
                    tcp.tw_queue.insert((e.deadline, tuple));
                    tcp.tw.insert(tuple, e);
                    *tcp.tw_ports.entry(s.local.port()).or_insert(0) += 1;
                }
            }
            if self.tcp.conns.get(&(s.local, s.remote)) == Some(&hd) {
                self.tcp.conns.remove(&(s.local, s.remote));
            }
            if self.tcp.listeners.get(&s.local.port()) == Some(&hd) {
                self.tcp.listeners.remove(&s.local.port());
            }
            if let Some(p) = s.parent {
                self.tcp_child_gone(p);
            }
            self.tcp.children.remove(&hd);
        }
    }

    /// A listener's child was accepted or freed.
    fn tcp_child_gone(&mut self, l: Handle) {
        if let Some(n) = self.tcp.children.get_mut(&l) {
            *n -= 1;
            if *n == 0 {
                self.tcp.children.remove(&l);
            }
        }
    }

    // ---- the socket calls --------------------------------------------

    fn tcp_sock(&self, h: TcpHandle) -> Result<&TcpSocket, Error> {
        self.tcp
            .sockets
            .get(h.0)
            .filter(|s| s.owned)
            .ok_or(Error::BadHandle)
    }

    fn tcp_sock_mut(&mut self, h: TcpHandle) -> Result<&mut TcpSocket, Error> {
        self.tcp
            .sockets
            .get_mut(h.0)
            .filter(|s| s.owned)
            .ok_or(Error::BadHandle)
    }

    fn tcp_port_in_use(&self, port: u16) -> bool {
        self.tcp.listeners.contains_key(&port)
            || self.tcp.tw_ports.contains_key(&port)
            || self.tcp.sockets.iter().any(|(_, s)| s.local.port() == port)
    }

    /// Listens on `port`; up to `backlog` connections may wait, half-open
    /// or established, for `tcp_accept`.
    pub fn tcp_listen(
        &mut self,
        port: u16,
        backlog: usize,
    ) -> Result<TcpHandle, Error> {
        if port == 0 || self.tcp.listeners.contains_key(&port) {
            return Err(Error::AddrInUse);
        }
        let local = SocketAddrV4::new(self.cfg.ip, port);
        let s = TcpSocket::listener(&self.cfg, local, backlog);
        let hd = self.tcp.sockets.insert(s).ok_or(Error::TooManySockets)?;
        self.tcp.listeners.insert(port, hd);
        self.tcp_schedule(hd);
        Ok(TcpHandle(hd))
    }

    /// The next established connection on a listener, oldest first.
    pub fn tcp_accept(&mut self, l: TcpHandle) -> Result<TcpHandle, Error> {
        loop {
            let ls = self.tcp_sock_mut(l)?;
            if ls.state != State::Listen {
                return Err(Error::NotConnected);
            }
            let Some(c) = ls.accept_queue.pop_front() else {
                return Err(Error::WouldBlock);
            };
            // A connection reset while it waited is gone: try the next.
            if let Some(s) = self.tcp.sockets.get_mut(c) {
                s.owned = true;
                if let Some(p) = s.parent.take() {
                    self.tcp_child_gone(p);
                }
                self.tcp_schedule(c);
                return Ok(TcpHandle(c));
            }
        }
    }

    /// Opens a connection to `remote` from `local_port` (0: an ephemeral
    /// port). The SYN goes out with the next `poll`; the connection is
    /// usable when `tcp_state` says ESTABLISHED, and data sent before
    /// that waits for it.
    pub fn tcp_connect(
        &mut self,
        local_port: u16,
        remote: SocketAddrV4,
    ) -> Result<TcpHandle, Error> {
        if !ipv4::is_unicast_host(*remote.ip()) || remote.port() == 0 {
            return Err(Error::Unreachable {
                from: self.cfg.ip,
                code: crate::icmp::HOST_UNREACHABLE,
            });
        }
        if self.routes.next_hop(*remote.ip()).is_none() {
            return Err(Error::NoRoute);
        }
        let ip = self.cfg.ip;
        let port = if local_port != 0 {
            let key = (SocketAddrV4::new(ip, local_port), remote);
            if self.tcp.conns.contains_key(&key)
                || self.tcp.tw.contains_key(&key)
            {
                return Err(Error::AddrInUse);
            }
            local_port
        } else {
            // A random start, then a walk, as for UDP (RFC 6056).
            let (lo, hi) = self.cfg.tcp.ephemeral;
            let span = u32::from(hi.saturating_sub(lo)) + 1;
            let start = self.tcp.ports.range_u16(lo, hi);
            // Chapter 15: with a stack per NIC queue, skip the ports whose
            // replies the NIC would hand to another stack.
            let rss = self.cfg.tcp.rss_ports.as_ref();
            let here = |p| {
                rss.is_none_or(|r| {
                    r.lands_here(SocketAddrV4::new(ip, p), remote)
                })
            };
            (0..span)
                .map(|i| lo + ((u32::from(start - lo) + i) % span) as u16)
                .find(|&p| !self.tcp_port_in_use(p) && here(p))
                .ok_or(Error::NoFreePort)?
        };
        let local = SocketAddrV4::new(ip, port);
        let s = TcpSocket::connect(&self.cfg, local, remote);
        let hd = self.tcp.sockets.insert(s).ok_or(Error::TooManySockets)?;
        self.tcp.conns.insert((local, remote), hd);
        self.stats.tcp_active_opens += 1;
        self.tcp_schedule(hd);
        Ok(TcpHandle(hd))
    }

    /// Queues as much of `data` as the send buffer takes; returns how much
    /// (`WouldBlock` when it is full).
    pub fn tcp_send(
        &mut self,
        h: TcpHandle,
        data: &[u8],
    ) -> Result<usize, Error> {
        let n = self.tcp_sock_mut(h)?.send(data);
        // Only bytes queued can give the socket something to send.
        if matches!(n, Ok(k) if k > 0) {
            self.tcp_schedule(h.0);
        }
        n
    }

    /// Reads received bytes. `Ok(0)` means the peer closed its side and
    /// everything before its FIN has been read.
    pub fn tcp_recv(
        &mut self,
        h: TcpHandle,
        buf: &mut [u8],
    ) -> Result<usize, Error> {
        let n = self.tcp_sock_mut(h)?.recv(buf);
        // Reading may open the window enough for an update; a read that
        // took nothing changed nothing.
        if matches!(n, Ok(k) if k > 0) {
            self.tcp_schedule(h.0);
        }
        n
    }

    /// No more data from us: a FIN follows what is queued (half-close;
    /// we can still receive).
    pub fn tcp_shutdown(&mut self, h: TcpHandle) -> Result<(), Error> {
        self.tcp_sock_mut(h)?.shutdown();
        self.tcp_schedule(h.0);
        Ok(())
    }

    /// Closes the socket and lets go of the handle. The connection ends
    /// on its own (FIN, then FIN-WAIT or TIME-WAIT) after the handle is
    /// gone. A listener's waiting connections are reset.
    pub fn tcp_close(&mut self, h: TcpHandle) -> Result<(), Error> {
        let (now, cfg) = (self.tcp.now, &self.cfg.tcp);
        let s = self
            .tcp
            .sockets
            .get_mut(h.0)
            .filter(|s| s.owned)
            .ok_or(Error::BadHandle)?;
        let listener = s.state == State::Listen;
        // Unread data turns the close into a RST (chapter 10).
        s.release(now, cfg, &mut self.stats);
        if listener {
            let children: Vec<Handle> = self
                .tcp
                .sockets
                .iter()
                .filter(|(_, c)| c.parent == Some(h.0))
                .map(|(c, _)| c)
                .collect();
            for c in children {
                if let Some(s) = self.tcp.sockets.get_mut(c) {
                    s.abort();
                }
                self.tcp_schedule(c);
            }
        }
        // A RST still to send keeps the socket until the next poll.
        let rst = self.tcp.sockets.get(h.0);
        if !rst.is_some_and(|s| s.output_ready(Mode::Poll)) {
            self.tcp_reap(h.0);
        }
        self.tcp_schedule(h.0);
        Ok(())
    }

    /// Turns Nagle's algorithm off (`true`) or on for one connection, as
    /// TCP_NODELAY does (RFC 9293 MUST-17).
    pub fn tcp_set_nodelay(
        &mut self,
        h: TcpHandle,
        on: bool,
    ) -> Result<(), Error> {
        self.tcp_sock_mut(h)?.set_nodelay(on);
        self.tcp_schedule(h.0);
        Ok(())
    }

    /// Resets the connection (RST) and lets go of the handle.
    pub fn tcp_abort(&mut self, h: TcpHandle) -> Result<(), Error> {
        let s = self.tcp_sock_mut(h)?;
        s.abort();
        s.owned = false;
        self.tcp_schedule(h.0);
        Ok(())
    }

    /// What the scheduling has cost so far (tests/sched.rs): calls of
    /// `tcp_schedule`, timer index operations, ready set operations.
    #[doc(hidden)]
    pub fn tcp_sched_ops(&self) -> [u64; 3] {
        self.tcp.sched_ops
    }

    pub fn tcp_state(&self, h: TcpHandle) -> Result<State, Error> {
        self.tcp_sock(h).map(|s| s.state)
    }

    /// The error that ended the connection, if one did.
    pub fn tcp_error(&self, h: TcpHandle) -> Result<Option<Error>, Error> {
        self.tcp_sock(h).map(|s| s.error)
    }

    pub fn tcp_info(&self, h: TcpHandle) -> Result<TcpInfo, Error> {
        self.tcp_sock(h).map(|s| s.info())
    }

    /// Every TCP socket, those the application closed included (what
    /// `ss -ta` lists).
    pub fn tcp_sockets(&self) -> Vec<TcpInfo> {
        let live = self.tcp.sockets.iter().map(|(_, s)| s.info());
        let tw = self.tcp.tw.iter().map(|(&(l, r), t)| t.info(l, r));
        live.chain(tw).collect()
    }

    /// Sends `seg` on the connection's addresses as it stands, without
    /// changing the connection's state: for experiments that play an
    /// attacker or a broken peer.
    pub fn tcp_inject(
        &mut self,
        h: TcpHandle,
        seg: Inject,
    ) -> Result<(), Error> {
        self.tcp_sock_mut(h)?.inject(seg);
        self.tcp_schedule(h.0);
        Ok(())
    }
}
