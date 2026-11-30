//! The stack: one network interface, its addresses, caches and sockets.
//! Three entry points move it forward, and all three take the time from
//! the caller:
//!
//! - `receive(now, frame, tx)`: one frame from the link; answers that need
//!   no waiting (ARP replies, echo replies, ICMP errors) go to `tx` at once;
//! - `poll(now, tx)`: timers (ARP retries, reassembly timeouts) and the
//!   sockets' send queues;
//! - `poll_at()`: when `poll` next has work, so the driver knows how long
//!   it may sleep.

use crate::Tx;
use crate::arp::{ArpAction, ArpCache, ArpPacket, OP_REPLY, OP_REQUEST};
use crate::config::Config;
use crate::eth::{self, Frame, MacAddr};
use crate::icmp::{self, Message};
use crate::ipv4::frag::{self, FragResult, Reassembler};
use crate::ipv4::route::RouteTable;
use crate::ipv4::{self, HEADER_LEN, Ipv4Header};
use crate::rng::Rng;
use crate::socket::{
    EchoOut, Error, IcmpEvent, IcmpHandle, IcmpSocket, Slab, TcpHandle,
    UdpHandle, UdpSocket,
};
use crate::stats::Stats;
use crate::time::{Duration, Instant, earliest};
use crate::trace::{self, Detail, Dir, TraceLine};
use crate::udp::{self, UdpHeader};
use crate::wire::{be16, ip};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};

// TCP's half of the stack: demultiplexing, the socket calls, sending.
mod tcp;

/// The largest UDP payload IPv4 can carry: 65535 - 20 - 8.
pub const MAX_UDP_PAYLOAD: usize = 65507;

const UNREACH: u8 = icmp::DEST_UNREACHABLE;
const TIME_EXC: u8 = icmp::TIME_EXCEEDED;

#[derive(Debug)]
pub struct Stack {
    cfg: Config,
    routes: RouteTable,
    arp: ArpCache,
    frag: Reassembler,
    rng: Rng,
    ip_id: u16,
    udp: Slab<UdpSocket>,
    icmp: Slab<IcmpSocket>,
    tcp: crate::tcp::Tcp,
    stats: Stats,
    trace: Vec<TraceLine>,
    /// TCP sockets that may have become readable, writable, acceptable or
    /// closed since the last `tcp_events` (only while `watch_events`).
    events: Vec<TcpHandle>,
    watch_events: bool,
}

impl Stack {
    pub fn new(cfg: Config) -> Stack {
        let mut rng = Rng::new(cfg.seed);
        let ip_id = rng.next_u16();
        Stack {
            routes: RouteTable::for_host(cfg.ip, cfg.prefix_len, cfg.gateway),
            arp: ArpCache::new(&cfg.arp),
            frag: Reassembler::new(&cfg.ipv4),
            rng,
            ip_id,
            udp: Slab::new(cfg.udp.max_sockets),
            icmp: Slab::new(cfg.icmp.max_sockets),
            tcp: crate::tcp::Tcp::new(&cfg),
            stats: Stats::default(),
            trace: Vec::new(),
            events: Vec::new(),
            watch_events: false,
            cfg,
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn routes(&self) -> &RouteTable {
        &self.routes
    }

    /// The ARP cache's live entries: address, MAC, time left.
    pub fn arp_entries(
        &self,
        now: Instant,
    ) -> Vec<(Ipv4Addr, MacAddr, Duration)> {
        self.arp.entries(now).collect()
    }

    /// The trace lines recorded since the last call (`cfg.trace` > 0).
    pub fn take_trace(&mut self) -> Vec<TraceLine> {
        std::mem::take(&mut self.trace)
    }

    /// Starts recording socket events for `tcp_events` (chapter 13's
    /// executor). Off by default, so a program that never asks for the
    /// events does not collect them.
    pub fn watch_tcp_events(&mut self) {
        self.watch_events = true;
    }

    /// The TCP sockets whose readiness may have changed since the last
    /// call: a segment arrived for them, their state changed, or (for a
    /// listener) a connection joined the accept queue. A hint, not a
    /// promise: the socket call that follows may still say `WouldBlock`.
    pub fn tcp_events(&mut self) -> std::vec::Drain<'_, TcpHandle> {
        self.events.drain(..)
    }

    fn tcp_event(&mut self, h: crate::socket::Handle) {
        if self.watch_events {
            self.events.push(TcpHandle(h));
        }
    }

    /// When `poll` next has work: `Instant::ZERO` means "now".
    pub fn poll_at(&self) -> Option<Instant> {
        let queued = self.udp.iter().any(|(_, s)| !s.tx.is_empty())
            || self.icmp.iter().any(|(_, s)| !s.tx.is_empty());
        if queued {
            return Some(Instant::ZERO);
        }
        let timers = earliest(self.arp.poll_at(), self.frag.poll_at());
        earliest(timers, self.tcp_poll_at())
    }

    fn record(&mut self, now: Instant, dir: Dir, frame: &[u8]) {
        if self.cfg.trace == 0 {
            return;
        }
        let d = Detail {
            link: self.cfg.trace >= 3,
            verbose: self.cfg.trace >= 2,
        };
        let text = trace::describe(frame, d);
        self.trace.push(TraceLine { at: now, dir, text });
    }

    // ---- receive path ------------------------------------------------

    /// Handles one frame from the link.
    pub fn receive<T: Tx>(&mut self, now: Instant, frame: &[u8], tx: &mut T) {
        self.stats.eth_rx += 1;
        self.record(now, Dir::In, frame);
        let Ok(f) = Frame::parse(frame) else {
            self.stats.eth_bad += 1;
            return;
        };
        if f.dst != self.cfg.mac && !f.dst.is_broadcast() {
            self.stats.eth_not_for_us += 1;
            return;
        }
        match f.ethertype {
            eth::ETHERTYPE_ARP => self.arp_input(now, f.payload, tx),
            eth::ETHERTYPE_IPV4 => {
                self.ip_input(now, f.payload, f.dst.is_broadcast(), tx)
            }
            _ => self.stats.eth_unknown_type += 1,
        }
    }

    fn arp_input<T: Tx>(&mut self, now: Instant, b: &[u8], tx: &mut T) {
        let Ok(p) = ArpPacket::parse(b) else {
            self.stats.arp_bad += 1;
            return;
        };
        self.stats.arp_rx += 1;
        if p.op == OP_REPLY {
            self.stats.arp_replies_rx += 1;
        }
        // An ARP probe (RFC 5227) has sender 0.0.0.0: nothing to learn.
        if !ipv4::is_unicast_host(p.sender_ip) || p.sender_ip == self.cfg.ip {
            return;
        }
        // RFC 826, "Packet Reception": update the sender's entry if we
        // have one ("merge"); add it if the packet is for us.
        let for_us = p.target_ip == self.cfg.ip;
        if for_us || self.arp.has(p.sender_ip) {
            let waiting = self.arp.insert(now, p.sender_ip, p.sender_mac);
            for pkt in waiting {
                self.emit(now, tx, p.sender_mac, eth::ETHERTYPE_IPV4, &pkt);
            }
        }
        if for_us && p.op == OP_REQUEST {
            let reply = ArpPacket {
                op: OP_REPLY,
                sender_mac: self.cfg.mac,
                sender_ip: self.cfg.ip,
                target_mac: p.sender_mac,
                target_ip: p.sender_ip,
            };
            let mut b = [0u8; crate::arp::PACKET_LEN];
            reply.write(&mut b);
            if self.emit(now, tx, p.sender_mac, eth::ETHERTYPE_ARP, &b) {
                self.stats.arp_requests_answered += 1;
            }
        }
    }

    fn ip_input<T: Tx>(
        &mut self,
        now: Instant,
        b: &[u8],
        link_broadcast: bool,
        tx: &mut T,
    ) {
        let (h, payload) = match Ipv4Header::parse(b) {
            Ok(x) => x,
            Err(_) => {
                self.stats.ip_bad_header += 1;
                return;
            }
        };
        self.stats.ip_rx += 1;
        let ip_broadcast =
            h.dst.is_broadcast() || self.routes.is_subnet_broadcast(h.dst);
        if h.dst != self.cfg.ip && !ip_broadcast {
            // A host does not forward (RFC 1122 3.3.1).
            self.stats.ip_not_for_us += 1;
            return;
        }
        // RFC 1122 3.2.1.3: our subnet's broadcast address is not a host
        // either, though is_unicast_host cannot know it.
        if !ipv4::is_unicast_host(h.src)
            || self.routes.is_subnet_broadcast(h.src)
        {
            self.stats.ip_bad_source += 1;
            return;
        }
        let broadcast = link_broadcast || ip_broadcast;
        let packet = &b[..usize::from(h.total_len)];
        if !h.is_fragment() {
            self.deliver(now, &h, packet, payload, broadcast, tx);
            return;
        }
        self.stats.frag_rx += 1;
        if !self.cfg.ipv4.reassemble {
            self.stats.frag_dropped += 1;
            return;
        }
        match self.frag.insert(now, &h, packet, payload) {
            FragResult::Complete(data) => {
                self.stats.frag_reassembled += 1;
                // The datagram as if it had come in one piece, so that an
                // ICMP error can quote its header.
                let mut whole = h;
                whole.header_len = HEADER_LEN;
                whole.frag_offset = 0;
                whole.more_fragments = false;
                whole.total_len = (HEADER_LEN + data.len()) as u16;
                let mut packet = vec![0u8; HEADER_LEN + data.len()];
                whole.write(&mut packet);
                packet[HEADER_LEN..].copy_from_slice(&data);
                self.deliver(now, &whole, &packet, &data, broadcast, tx);
            }
            FragResult::Dropped(_) => self.stats.frag_dropped += 1,
            FragResult::Incomplete | FragResult::Duplicate => {}
        }
    }

    fn deliver<T: Tx>(
        &mut self,
        now: Instant,
        h: &Ipv4Header,
        packet: &[u8],
        payload: &[u8],
        broadcast: bool,
        tx: &mut T,
    ) {
        match h.proto {
            ipv4::PROTO_ICMP => self.icmp_input(now, h, payload, broadcast, tx),
            ipv4::PROTO_UDP => {
                self.udp_input(now, h, packet, payload, broadcast, tx)
            }
            ipv4::PROTO_TCP => self.tcp_input(now, h, payload, broadcast, tx),
            _ => {
                self.stats.ip_unknown_proto += 1;
                if !broadcast {
                    let code = icmp::PROTOCOL_UNREACHABLE;
                    self.send_icmp_error(now, tx, h, packet, UNREACH, code, 0);
                }
            }
        }
    }

    fn icmp_input<T: Tx>(
        &mut self,
        now: Instant,
        h: &Ipv4Header,
        payload: &[u8],
        broadcast: bool,
        tx: &mut T,
    ) {
        self.stats.icmp_rx += 1;
        let Ok(msg) = Message::parse(payload) else {
            self.stats.icmp_bad += 1;
            return;
        };
        match msg {
            Message::EchoRequest { .. } => {
                self.stats.icmp_echo_requests_rx += 1;
                // Linux, too, ignores broadcast pings by default
                // (net.ipv4.icmp_echo_ignore_broadcasts = 1).
                if broadcast || !self.cfg.icmp.echo_reply {
                    return;
                }
                // RFC 1122 3.2.2.6: the data comes back unchanged and the
                // reply's source is the address the request was sent to.
                let ttl = self.cfg.ipv4.ttl;
                let sent = self.send_ip(
                    now,
                    tx,
                    h.src,
                    ipv4::PROTO_ICMP,
                    ttl,
                    payload.len(),
                    |b| {
                        b.copy_from_slice(payload);
                        icmp::request_to_reply(b);
                    },
                );
                if sent.is_ok() {
                    self.stats.icmp_echo_replies_tx += 1;
                }
            }
            Message::EchoReply { ident, seq, data } => {
                let max = self.cfg.icmp.rx_queue;
                let ev = IcmpEvent::EchoReply {
                    from: h.src,
                    seq,
                    ttl: h.ttl,
                    data: data.to_vec(),
                };
                if let Some((_, s)) =
                    self.icmp.iter_mut().find(|(_, s)| s.ident == ident)
                    && s.rx.len() < max
                {
                    s.rx.push_back(ev);
                }
            }
            Message::Error {
                ty, code, original, ..
            } => {
                self.stats.icmp_errors_rx += 1;
                self.icmp_error_input(h.src, ty, code, original);
            }
            Message::Other { .. } => {}
        }
    }

    /// Hands an ICMP error to the socket whose packet it quotes (RFC 1122
    /// 3.2.2: the protocol is taken from the quoted header).
    fn icmp_error_input(
        &mut self,
        from: Ipv4Addr,
        ty: u8,
        code: u8,
        original: &[u8],
    ) {
        // The quote is cut short on purpose, so Ipv4Header::parse (which
        // checks Total Length) does not apply; read just what we need.
        let ihl = original.first().map(|b| usize::from(b & 0x0f) * 4);
        let (Some(ihl), Some(&proto), Some(src)) =
            (ihl, original.get(9), ip(original, 12))
        else {
            return;
        };
        if src != self.cfg.ip || ihl < HEADER_LEN {
            return;
        }
        let l4 = original.get(ihl..).unwrap_or(&[]);
        let error = if ty == icmp::DEST_UNREACHABLE {
            Error::Unreachable { from, code }
        } else {
            Error::TimeExceeded { from, code }
        };
        match proto {
            ipv4::PROTO_UDP => {
                let Some(port) = be16(l4, 0) else { return };
                let max = self.cfg.udp.rx_queue;
                if let Some((_, s)) =
                    self.udp.iter_mut().find(|(_, s)| s.port == port)
                    && s.errors.len() < max
                {
                    s.errors.push_back(error);
                }
            }
            ipv4::PROTO_ICMP => {
                let (Some(&t), Some(ident), Some(seq)) =
                    (l4.first(), be16(l4, 4), be16(l4, 6))
                else {
                    return;
                };
                let max = self.cfg.icmp.rx_queue;
                if t == icmp::ECHO_REQUEST
                    && let Some((_, s)) =
                        self.icmp.iter_mut().find(|(_, s)| s.ident == ident)
                    && s.rx.len() < max
                {
                    s.rx.push_back(IcmpEvent::Error { from, seq, error });
                }
            }
            ipv4::PROTO_TCP => {
                if let Some(dst) = ip(original, 16) {
                    self.tcp_icmp_error(dst, l4, error);
                }
            }
            _ => {}
        }
    }

    fn udp_input<T: Tx>(
        &mut self,
        now: Instant,
        h: &Ipv4Header,
        packet: &[u8],
        payload: &[u8],
        broadcast: bool,
        tx: &mut T,
    ) {
        let Ok((u, data)) = UdpHeader::parse(payload, h.src, h.dst) else {
            self.stats.udp_bad += 1;
            return;
        };
        self.stats.udp_rx += 1;
        let max = self.cfg.udp.rx_queue;
        let from = SocketAddrV4::new(h.src, u.src_port);
        let sock = self.udp.iter_mut().find(|(_, s)| s.port == u.dst_port);
        match sock {
            Some((_, s)) if s.rx.len() < max => {
                s.rx.push_back((from, data.to_vec()));
            }
            Some(_) => self.stats.udp_queue_full += 1,
            None => {
                self.stats.udp_no_port += 1;
                if !broadcast && self.cfg.icmp.port_unreachable {
                    let code = icmp::PORT_UNREACHABLE;
                    self.send_icmp_error(now, tx, h, packet, UNREACH, code, 0);
                }
            }
        }
    }

    // ---- send path ---------------------------------------------------

    /// Writes one frame to `tx`: Ethernet header from us to `dst`, then
    /// `payload`. Returns false if `tx` had no room.
    fn emit<T: Tx>(
        &mut self,
        now: Instant,
        tx: &mut T,
        dst: MacAddr,
        ethertype: u16,
        payload: &[u8],
    ) -> bool {
        self.emit_with(now, tx, dst, ethertype, payload.len(), |b| {
            b.copy_from_slice(payload)
        })
    }

    /// Like `emit`, with `fill` writing the `len` payload bytes in place.
    fn emit_with<T: Tx>(
        &mut self,
        now: Instant,
        tx: &mut T,
        dst: MacAddr,
        ethertype: u16,
        len: usize,
        fill: impl FnOnce(&mut [u8]),
    ) -> bool {
        let Some(buf) = tx.alloc(eth::frame_len(len)) else {
            self.stats.tx_no_room += 1;
            return false;
        };
        eth::write_header(buf, dst, self.cfg.mac, ethertype);
        fill(&mut buf[eth::HEADER_LEN..eth::HEADER_LEN + len]);
        self.record(now, Dir::Out, buf);
        true
    }

    fn send_arp_request<T: Tx>(
        &mut self,
        now: Instant,
        tx: &mut T,
        target: Ipv4Addr,
    ) {
        let req = ArpPacket {
            op: OP_REQUEST,
            sender_mac: self.cfg.mac,
            sender_ip: self.cfg.ip,
            target_mac: MacAddr::ZERO,
            target_ip: target,
        };
        let mut b = [0u8; crate::arp::PACKET_LEN];
        req.write(&mut b);
        if self.emit(now, tx, MacAddr::BROADCAST, eth::ETHERTYPE_ARP, &b) {
            self.stats.arp_requests_tx += 1;
        }
    }

    fn next_id(&mut self) -> u16 {
        self.ip_id = self.ip_id.wrapping_add(1);
        self.ip_id
    }

    /// Sends an IP packet of `len` payload bytes, written by `fill`, to
    /// `dst`: routes it, finds the next hop's MAC (or queues the packet
    /// and asks ARP), and splits it into fragments if it is bigger than
    /// the MTU. Part II's TCP sends through here too.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_ip<T: Tx>(
        &mut self,
        now: Instant,
        tx: &mut T,
        dst: Ipv4Addr,
        proto: u8,
        ttl: u8,
        len: usize,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<(), Error> {
        let Some(hop) = self.routes.next_hop(dst) else {
            self.stats.ip_no_route += 1;
            return Err(Error::NoRoute);
        };
        let fits = HEADER_LEN + len <= self.cfg.mtu;
        if HEADER_LEN + len > 65535 || (!fits && !self.cfg.ipv4.fragment) {
            self.stats.ip_too_big += 1;
            return Err(Error::TooBig);
        }
        let mut h = Ipv4Header::new(self.cfg.ip, dst, proto, ttl, len);
        h.id = self.next_id();
        let broadcast =
            dst.is_broadcast() || self.routes.is_subnet_broadcast(dst);
        let mac = if broadcast {
            Some(MacAddr::BROADCAST)
        } else {
            self.arp.lookup(now, hop)
        };
        if fits {
            h.dont_fragment = self.cfg.ipv4.dont_fragment;
            self.stats.ip_tx += 1;
            let total = HEADER_LEN + len;
            match mac {
                Some(mac) => {
                    let ty = eth::ETHERTYPE_IPV4;
                    self.emit_with(now, tx, mac, ty, total, |b| {
                        h.write(b);
                        fill(&mut b[HEADER_LEN..]);
                    });
                }
                None => {
                    let mut pkt = vec![0u8; total];
                    h.write(&mut pkt);
                    fill(&mut pkt[HEADER_LEN..]);
                    self.queue_for_arp(now, tx, hop, pkt);
                }
            }
            return Ok(());
        }
        // RFC 791 3.2, "An Example Fragmentation Procedure": same header
        // and ID in every piece, offsets in 8-byte units, MF on all but
        // the last.
        let mut data = vec![0u8; len];
        fill(&mut data);
        for (off, n, more) in frag::split(len, self.cfg.mtu) {
            let mut fh = h;
            fh.frag_offset = off;
            fh.more_fragments = more;
            fh.total_len = (HEADER_LEN + n) as u16;
            let mut pkt = vec![0u8; HEADER_LEN + n];
            fh.write(&mut pkt);
            pkt[HEADER_LEN..].copy_from_slice(&data[off..off + n]);
            self.stats.ip_tx += 1;
            self.stats.frag_tx += 1;
            match mac {
                Some(mac) => {
                    self.emit(now, tx, mac, eth::ETHERTYPE_IPV4, &pkt);
                }
                None => self.queue_for_arp(now, tx, hop, pkt),
            }
        }
        Ok(())
    }

    fn queue_for_arp<T: Tx>(
        &mut self,
        now: Instant,
        tx: &mut T,
        hop: Ipv4Addr,
        pkt: Vec<u8>,
    ) {
        let (ask, dropped) = self.arp.enqueue(now, hop, pkt);
        self.stats.arp_unresolved_drops += dropped as u64;
        if ask {
            self.send_arp_request(now, tx, hop);
        }
    }

    /// Sends an ICMP error about the packet `packet` (header `h`), unless
    /// RFC 1122 3.2.2 forbids it: never about an ICMP error, a fragment
    /// other than the first, or a packet from a non-host address.
    #[allow(clippy::too_many_arguments)]
    fn send_icmp_error<T: Tx>(
        &mut self,
        now: Instant,
        tx: &mut T,
        h: &Ipv4Header,
        packet: &[u8],
        ty: u8,
        code: u8,
        rest: u32,
    ) {
        if h.frag_offset != 0 || !ipv4::is_unicast_host(h.src) {
            return;
        }
        // RFC 1122 3.2.2: never about a datagram to a broadcast or
        // multicast address. The receive path knows about broadcasts; the
        // reassembly timeout only has the first fragment's header, so the
        // check belongs here (Linux: icmp_send's RTCF_BROADCAST test).
        if h.dst != self.cfg.ip {
            return;
        }
        if h.proto == ipv4::PROTO_ICMP {
            let t = packet.get(h.header_len).copied();
            let is_error =
                !matches!(t, Some(icmp::ECHO_REQUEST) | Some(icmp::ECHO_REPLY));
            if is_error {
                return;
            }
        }
        let quote = &packet[..icmp::quote_len(packet.len())];
        let ttl = self.cfg.ipv4.ttl;
        let len = icmp::HEADER_LEN + quote.len();
        let sent =
            self.send_ip(now, tx, h.src, ipv4::PROTO_ICMP, ttl, len, |b| {
                icmp::write_error(b, ty, code, rest, quote)
            });
        if sent.is_ok() {
            self.stats.icmp_errors_tx += 1;
        }
    }

    /// Timers and send queues.
    pub fn poll<T: Tx>(&mut self, now: Instant, tx: &mut T) {
        for action in self.arp.poll(now) {
            match action {
                ArpAction::Request(ip) => self.send_arp_request(now, tx, ip),
                ArpAction::GaveUp(_, n) => {
                    self.stats.arp_unresolved_drops += n as u64
                }
            }
        }
        for first in self.frag.expire(now) {
            self.stats.frag_timeouts += 1;
            // RFC 1122 3.3.2: Time Exceeded (code 1) to the sender, but
            // only if we got the first fragment, the one with the header
            // and transport ports worth quoting.
            let Some(q) = first else { continue };
            if let Ok(h) = quoted_header(&q) {
                let code = icmp::REASSEMBLY_EXCEEDED;
                self.send_icmp_error(now, tx, &h, &q, TIME_EXC, code, 0);
            }
        }
        self.drain_udp(now, tx);
        self.drain_icmp(now, tx);
        self.tcp_poll(now, tx);
    }

    fn drain_udp<T: Tx>(&mut self, now: Instant, tx: &mut T) {
        let mut out = Vec::new();
        for (_, s) in self.udp.iter_mut() {
            out.extend(s.tx.drain(..).map(|(to, d)| (s.port, to, d)));
        }
        for (port, to, data) in out {
            let len = udp::HEADER_LEN + data.len();
            let src = (self.cfg.ip, port);
            let dst = (*to.ip(), to.port());
            let ttl = self.cfg.ipv4.ttl;
            let r =
                self.send_ip(now, tx, dst.0, ipv4::PROTO_UDP, ttl, len, |b| {
                    udp::write(b, src, dst, &data)
                });
            if r.is_ok() {
                self.stats.udp_tx += 1;
            }
        }
    }

    fn drain_icmp<T: Tx>(&mut self, now: Instant, tx: &mut T) {
        let mut out = Vec::new();
        for (_, s) in self.icmp.iter_mut() {
            out.extend(s.tx.drain(..).map(|e| (s.ident, e)));
        }
        for (ident, e) in out {
            let len = icmp::HEADER_LEN + e.data.len();
            let p = ipv4::PROTO_ICMP;
            let _ = self.send_ip(now, tx, e.to, p, e.ttl, len, |b| {
                icmp::write_echo(b, icmp::ECHO_REQUEST, ident, e.seq, &e.data)
            });
        }
    }

    // ---- sockets -----------------------------------------------------

    /// Opens a UDP socket on `port`, or on a free ephemeral port if
    /// `port` is 0.
    pub fn udp_bind(&mut self, port: u16) -> Result<UdpHandle, Error> {
        let in_use =
            |s: &Slab<UdpSocket>, p| s.iter().any(|(_, x)| x.port == p);
        let port = if port != 0 {
            if in_use(&self.udp, port) {
                return Err(Error::AddrInUse);
            }
            port
        } else {
            // Start at a random port, then walk the range: a stranger
            // cannot guess our next port from the last one (RFC 6056).
            let (lo, hi) = self.cfg.udp.ephemeral;
            let span = u32::from(hi.saturating_sub(lo)) + 1;
            let start = self.rng.range_u16(lo, hi);
            (0..span)
                .map(|i| lo + ((u32::from(start - lo) + i) % span) as u16)
                .find(|&p| !in_use(&self.udp, p))
                .ok_or(Error::NoFreePort)?
        };
        let s = UdpSocket {
            port,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            errors: VecDeque::new(),
        };
        self.udp
            .insert(s)
            .map(UdpHandle)
            .ok_or(Error::TooManySockets)
    }

    pub fn udp_local_port(&self, h: UdpHandle) -> Result<u16, Error> {
        self.udp.get(h.0).map(|s| s.port).ok_or(Error::BadHandle)
    }

    /// Queues one datagram; the next `poll` sends it.
    pub fn udp_send_to(
        &mut self,
        h: UdpHandle,
        to: SocketAddrV4,
        data: &[u8],
    ) -> Result<(), Error> {
        let fits = HEADER_LEN + udp::HEADER_LEN + data.len() <= self.cfg.mtu;
        if data.len() > MAX_UDP_PAYLOAD || (!fits && !self.cfg.ipv4.fragment) {
            return Err(Error::TooBig);
        }
        if self.routes.next_hop(*to.ip()).is_none() {
            return Err(Error::NoRoute);
        }
        let max = self.cfg.udp.tx_queue;
        let s = self.udp.get_mut(h.0).ok_or(Error::BadHandle)?;
        if s.tx.len() >= max {
            return Err(Error::QueueFull);
        }
        s.tx.push_back((to, data.to_vec()));
        Ok(())
    }

    /// Takes the oldest datagram, copying at most `buf.len()` bytes of it
    /// (the rest is dropped, as recvfrom(2) does). An ICMP error that came
    /// back for this socket is returned once, before any data.
    pub fn udp_recv_from(
        &mut self,
        h: UdpHandle,
        buf: &mut [u8],
    ) -> Result<(usize, SocketAddrV4), Error> {
        let s = self.udp.get_mut(h.0).ok_or(Error::BadHandle)?;
        if let Some(e) = s.errors.pop_front() {
            return Err(e);
        }
        let (from, data) = s.rx.pop_front().ok_or(Error::WouldBlock)?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, from))
    }

    pub fn udp_close(&mut self, h: UdpHandle) -> Result<(), Error> {
        self.udp.remove(h.0).map(|_| ()).ok_or(Error::BadHandle)
    }

    /// Opens an echo socket with an identifier no other one uses.
    pub fn icmp_open(&mut self) -> Result<IcmpHandle, Error> {
        let ident = loop {
            let id = self.rng.next_u16();
            if !self.icmp.iter().any(|(_, s)| s.ident == id) {
                break id;
            }
        };
        let s = IcmpSocket {
            ident,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        self.icmp
            .insert(s)
            .map(IcmpHandle)
            .ok_or(Error::TooManySockets)
    }

    pub fn icmp_ident(&self, h: IcmpHandle) -> Result<u16, Error> {
        self.icmp.get(h.0).map(|s| s.ident).ok_or(Error::BadHandle)
    }

    /// Queues an echo request with sequence number `seq` and `data`;
    /// `ttl` overrides the configured TTL for this one packet.
    pub fn icmp_send_echo(
        &mut self,
        h: IcmpHandle,
        to: Ipv4Addr,
        seq: u16,
        ttl: Option<u8>,
        data: &[u8],
    ) -> Result<(), Error> {
        if HEADER_LEN + icmp::HEADER_LEN + data.len() > 65535 {
            return Err(Error::TooBig);
        }
        if self.routes.next_hop(to).is_none() {
            return Err(Error::NoRoute);
        }
        let ttl = ttl.unwrap_or(self.cfg.ipv4.ttl);
        let max = self.cfg.icmp.rx_queue;
        let s = self.icmp.get_mut(h.0).ok_or(Error::BadHandle)?;
        if s.tx.len() >= max {
            return Err(Error::QueueFull);
        }
        let data = data.to_vec();
        s.tx.push_back(EchoOut { to, seq, ttl, data });
        Ok(())
    }

    pub fn icmp_recv(&mut self, h: IcmpHandle) -> Result<IcmpEvent, Error> {
        let s = self.icmp.get_mut(h.0).ok_or(Error::BadHandle)?;
        s.rx.pop_front().ok_or(Error::WouldBlock)
    }

    pub fn icmp_close(&mut self, h: IcmpHandle) -> Result<(), Error> {
        self.icmp.remove(h.0).map(|_| ()).ok_or(Error::BadHandle)
    }
}

/// The header fields of a quoted packet (first fragment + 8 bytes), whose
/// Total Length is longer than what we have.
fn quoted_header(q: &[u8]) -> Result<Ipv4Header, ()> {
    let ihl = usize::from(q.first().ok_or(())? & 0x0f) * 4;
    if ihl < HEADER_LEN || q.len() < ihl {
        return Err(());
    }
    let mut h = Ipv4Header::new(
        ip(q, 12).ok_or(())?,
        ip(q, 16).ok_or(())?,
        q[9],
        q[8],
        0,
    );
    h.header_len = ihl;
    Ok(h)
}
