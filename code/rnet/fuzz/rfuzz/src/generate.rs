//! Route (c): a structure-aware random generator, no coverage. It knows
//! the protocols: it builds frames with the right lengths and checksums,
//! plays the hosts on rnet's link, answers rnet's ARP requests, and reads
//! the segments rnet sends so that its own carry sequence numbers in or
//! near the window. Then it gets things wrong on purpose: odd flags,
//! overlapping fragments, quotes cut short, a few flipped bytes.
//!
//! The same generator writes the seed inputs that routes (a) and (b)
//! start from. It lives in rfuzz, which is not instrumented: its own
//! branches must not count as coverage of rnet.

use rnet::arp::ArpPacket;
use rnet::checksum;
use rnet::eth::MacAddr;
use rnet::ipv4::Ipv4Header;
use rnet::rng::Rng;
use rnet::tcp::segment::{self, Header};
use rnet_fuzz::parsers::{DST, SRC};
use rnet_fuzz::record;
use rnet_fuzz::stack::StackRun;
use std::collections::VecDeque;
use std::net::Ipv4Addr;

/// Runs `f` without its coverage counting: the generator calls rnet's
/// writers and parsers itself, and those edges are not the target's.
pub fn quiet<T>(f: impl FnOnce() -> T) -> T {
    let saved = crate::sancov::counters().to_vec();
    let r = f();
    crate::sancov::counters().copy_from_slice(&saved);
    r
}

const US: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const US_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const BCAST: [u8; 6] = [0xff; 6];

/// A connection as the generator sees it from rnet's segments.
#[derive(Debug, Clone)]
struct Conn {
    remote: (Ipv4Addr, u16),
    local_port: u16,
    /// The sequence number rnet expects from the peer (its ACK field).
    peer_next: u32,
    /// rnet's next sequence number: what the peer acknowledges.
    rnet_next: u32,
}

pub struct Gen {
    rng: Rng,
    conns: Vec<Conn>,
    arp_asked: Vec<Ipv4Addr>,
    ping_ident: Option<u16>,
    queued: VecDeque<(u8, Vec<u8>)>,
    /// Never answer ARP and send from many hosts (the soak test).
    pub hostile: bool,
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn host_mac(a: Ipv4Addr) -> [u8; 6] {
    [2, 0, 0, 0, 0, a.octets()[3]]
}

/// An Ethernet frame, padded to 60 bytes.
pub fn eth(dst: [u8; 6], src: [u8; 6], ty: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len().max(46));
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ty.to_be_bytes());
    f.extend_from_slice(payload);
    f.resize(f.len().max(60), 0);
    f
}

fn ip_checksum(p: &mut [u8]) {
    let ihl = usize::from(p[0] & 0x0f) * 4;
    put16(p, 10, 0);
    let c = checksum::checksum(&p[..ihl]);
    put16(p, 10, c);
}

/// A TCP segment from `src` to `dst` with its checksum.
#[allow(clippy::too_many_arguments)]
pub fn tcp_segment(
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let opt_len = options.len().min(40) / 4 * 4;
    let hl = 20 + opt_len;
    let mut s = vec![0u8; hl + data.len()];
    put16(&mut s, 0, src.1);
    put16(&mut s, 2, dst.1);
    put32(&mut s, 4, seq);
    put32(&mut s, 8, ack);
    s[12] = ((hl / 4) as u8) << 4;
    s[13] = flags;
    put16(&mut s, 14, window);
    s[20..hl].copy_from_slice(&options[..opt_len]);
    s[hl..].copy_from_slice(data);
    let ps = checksum::pseudo_header(src.0, dst.0, 6, s.len() as u16);
    let c = checksum::finish(checksum::add(ps, &s));
    put16(&mut s, 16, c);
    s
}

fn udp_datagram(
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    d: &[u8],
) -> Vec<u8> {
    let mut u = vec![0u8; 8 + d.len()];
    rnet::udp::write(&mut u, src, dst, d);
    u
}

fn icmp_message(ty: u8, code: u8, rest: u32, body: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 8 + body.len()];
    rnet::icmp::write_error(&mut m, ty, code, rest, body);
    m
}

impl Gen {
    pub fn new(seed: u64) -> Gen {
        Gen {
            rng: Rng::new(seed),
            conns: Vec::new(),
            arp_asked: Vec::new(),
            ping_ident: None,
            queued: VecDeque::new(),
            hostile: false,
        }
    }

    fn r(&mut self, n: u64) -> u64 {
        self.rng.next_u64() % n.max(1)
    }

    fn pct(&mut self, p: u64) -> bool {
        self.r(100) < p
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.rng.next_u64() as u8).collect()
    }

    /// A payload size: mostly small, sometimes a full frame, sometimes a
    /// datagram that has to travel in fragments.
    fn size(&mut self) -> usize {
        match self.r(10) {
            0..=6 => self.r(65) as usize,
            7 | 8 => self.r(1473) as usize,
            _ => 1473 + self.r(4000) as usize,
        }
    }

    /// Learns from what rnet sent: ARP requests to answer, TCP sequence
    /// numbers, the ping's identifier.
    pub fn learn(&mut self, out: &[Vec<u8>]) {
        for f in out {
            if f.len() < 34 {
                continue;
            }
            let ty = u16::from_be_bytes([f[12], f[13]]);
            if ty == 0x0806 {
                if let Ok(p) = ArpPacket::parse(&f[14..])
                    && p.op == 1
                    && !self.arp_asked.contains(&p.target_ip)
                {
                    self.arp_asked.push(p.target_ip);
                }
                continue;
            }
            let Ok((h, l4)) = Ipv4Header::parse(&f[14..]) else {
                continue;
            };
            if h.is_fragment() {
                continue;
            }
            match h.proto {
                1 if l4.first() == Some(&8) && l4.len() >= 8 => {
                    self.ping_ident = Some(u16::from_be_bytes([l4[4], l4[5]]));
                }
                6 => self.learn_tcp(h.dst, l4),
                _ => {}
            }
        }
    }

    fn learn_tcp(&mut self, remote_ip: Ipv4Addr, l4: &[u8]) {
        let Ok((t, data)) = Header::parse(l4) else {
            return;
        };
        let remote = (remote_ip, t.dst_port);
        let i = self
            .conns
            .iter()
            .position(|c| c.remote == remote && c.local_port == t.src_port);
        if t.has(segment::RST) {
            if let Some(i) = i {
                self.conns.swap_remove(i);
            }
            return;
        }
        let c = match i {
            Some(i) => &mut self.conns[i],
            None => {
                if self.conns.len() >= 16 {
                    self.conns.remove(0);
                }
                self.conns.push(Conn {
                    remote,
                    local_port: t.src_port,
                    peer_next: 0,
                    rnet_next: 0,
                });
                self.conns.last_mut().expect("just pushed")
            }
        };
        c.rnet_next = (t.seq + t.seg_len(data.len())).0;
        if t.has(segment::ACK) {
            c.peer_next = t.ack.0;
        }
    }

    /// The next record for the `stack` target: control byte and frame.
    pub fn record(&mut self) -> (u8, Vec<u8>) {
        if let Some(r) = self.queued.pop_front() {
            return r;
        }
        let time = match self.r(100) {
            0..=59 => 0,
            60..=74 => 1,
            75..=84 => 2,
            85..=91 => 3,
            92..=95 => 4,
            96..=97 => 5,
            98 => 6,
            _ => 7,
        };
        let mut ctl = time << 1;
        if self.pct(70) {
            ctl |= 0x10;
        }
        if self.pct(3) {
            ctl |= 0x20;
        }
        if self.pct(8) {
            ctl |= 0x40;
        }
        if self.pct(2) {
            ctl |= 0x80;
        }
        let mut frames = self.frames();
        if self.pct(10) {
            let n = frames.len();
            let i = self.r(n as u64) as usize;
            self.flip(&mut frames[i], 4);
            if self.pct(50) {
                ctl |= 1;
            }
        }
        let first = frames.remove(0);
        for f in frames {
            // Fragments that follow: no application step, same time.
            self.queued.push_back((ctl & 1, f));
        }
        (ctl, first)
    }

    fn flip(&mut self, f: &mut [u8], max: u64) {
        if f.is_empty() {
            return;
        }
        for _ in 0..1 + self.r(max) {
            let i = self.r(f.len() as u64) as usize;
            f[i] = self.rng.next_u64() as u8;
        }
    }

    /// One frame of any kind (the fragments of a datagram count as one).
    fn frames(&mut self) -> Vec<Vec<u8>> {
        if !self.hostile && !self.arp_asked.is_empty() && self.pct(70) {
            let ip = self.arp_asked.remove(0);
            return vec![self.arp_frame(2, ip, host_mac(ip), US)];
        }
        let (src, src_mac) = self.source();
        match self.r(100) {
            0..=9 => vec![self.arp_any(src, src_mac)],
            10..=44 => {
                let seg = self.tcp_any(src);
                self.ip_frames(src, src_mac, 6, seg)
            }
            45..=56 => {
                let m = self.icmp_any(src);
                self.ip_frames(src, src_mac, 1, m)
            }
            57..=72 => {
                let port = if self.pct(60) {
                    7
                } else {
                    self.r(65536) as u16
                };
                let n = self.size();
                let d = self.bytes(n);
                let sport = 1024 + self.r(60000) as u16;
                let mut u = udp_datagram((src, sport), (US, port), &d);
                if self.pct(10) {
                    put16(&mut u, 6, 0);
                }
                if self.pct(5) {
                    let l = self.r(u.len() as u64 + 16) as u16;
                    put16(&mut u, 4, l);
                }
                self.ip_frames(src, src_mac, 17, u)
            }
            73..=77 => {
                let proto = [2, 4, 41, 47, 50, 132, 255][self.r(7) as usize];
                let n = self.size();
                let d = self.bytes(n);
                self.ip_frames(src, src_mac, proto, d)
            }
            _ => {
                let n = self.r(120) as usize;
                let mut f = self.bytes(n);
                if f.len() >= 14 && self.pct(70) {
                    f[..6].copy_from_slice(&US_MAC);
                    f[12] = 0x08;
                    f[13] = [0x00, 0x06, 0xdd][self.r(3) as usize];
                }
                vec![f]
            }
        }
    }

    /// Who sends: mostly the kernel at 10.0.0.1, sometimes another host
    /// on the link, a host beyond the gateway, or an address no host has.
    fn source(&mut self) -> (Ipv4Addr, [u8; 6]) {
        let p = if self.hostile { 70 } else { self.r(100) };
        match p {
            0..=69 => (PEER, PEER_MAC),
            70..=84 => {
                let a = Ipv4Addr::new(10, 0, 0, 3 + self.r(252) as u8);
                (a, host_mac(a))
            }
            85..=94 => (Ipv4Addr::from(self.rng.next_u64() as u32), PEER_MAC),
            _ => {
                let odd = [
                    US,
                    Ipv4Addr::UNSPECIFIED,
                    Ipv4Addr::BROADCAST,
                    Ipv4Addr::new(127, 0, 0, 1),
                    Ipv4Addr::new(224, 0, 0, 1),
                    Ipv4Addr::new(10, 0, 0, 255),
                ];
                (odd[self.r(6) as usize], PEER_MAC)
            }
        }
    }

    fn arp_frame(
        &mut self,
        op: u16,
        sender: Ipv4Addr,
        mac: [u8; 6],
        target: Ipv4Addr,
    ) -> Vec<u8> {
        let p = ArpPacket {
            op,
            sender_mac: MacAddr(mac),
            sender_ip: sender,
            target_mac: if op == 2 {
                MacAddr(US_MAC)
            } else {
                MacAddr::ZERO
            },
            target_ip: target,
        };
        let mut b = [0u8; 28];
        p.write(&mut b);
        let dst = if op == 1 { BCAST } else { US_MAC };
        eth(dst, mac, 0x0806, &b)
    }

    fn arp_any(&mut self, src: Ipv4Addr, src_mac: [u8; 6]) -> Vec<u8> {
        let op = match self.r(10) {
            0..=5 => 1,
            6..=8 => 2,
            _ => self.r(5) as u16,
        };
        let target = if self.pct(85) { US } else { src };
        let mac = match self.r(100) {
            0..=2 => BCAST,
            3..=4 => [0x01, 0, 0x5e, 0, 0, 1],
            _ => src_mac,
        };
        let mut f = self.arp_frame(op, src, mac, target);
        if self.pct(8) {
            // Wrong hardware type, protocol or lengths.
            let i = 14 + self.r(6) as usize;
            f[i] = self.rng.next_u64() as u8;
        }
        f
    }

    fn ip_packet(
        &mut self,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut h = Ipv4Header::new(src, dst, proto, 64, payload.len());
        h.id = self.r(65536) as u16;
        h.dont_fragment = self.pct(50);
        if self.pct(10) {
            h.ttl = self.r(256) as u8;
        }
        if self.pct(5) {
            h.tos = self.r(256) as u8;
        }
        let opts = if self.pct(5) {
            let n = 4 * (1 + self.r(10) as usize);
            let mut o = self.bytes(n);
            if self.pct(50) {
                o.fill(1); // NOPs
            }
            o
        } else {
            Vec::new()
        };
        let hl = 20 + opts.len();
        let mut p = vec![0u8; hl + payload.len()];
        h.write(&mut p);
        p[0] = 0x40 | (hl / 4) as u8;
        put16(&mut p, 2, (hl + payload.len()).min(65535) as u16);
        p[20..hl].copy_from_slice(&opts);
        p[hl..].copy_from_slice(payload);
        ip_checksum(&mut p);
        p
    }

    fn destination(&mut self) -> (Ipv4Addr, [u8; 6]) {
        match self.r(100) {
            0..=84 => (US, US_MAC),
            85..=89 => (Ipv4Addr::new(10, 0, 0, 255), BCAST),
            90..=93 => (Ipv4Addr::BROADCAST, BCAST),
            94..=95 => (US, BCAST),
            96..=97 => (PEER, US_MAC),
            _ => (Ipv4Addr::from(self.rng.next_u64() as u32), US_MAC),
        }
    }

    /// The frames of one IP datagram: whole, or in fragments that may
    /// come out of order, twice, overlapping or not at all.
    fn ip_frames(
        &mut self,
        src: Ipv4Addr,
        src_mac: [u8; 6],
        proto: u8,
        payload: Vec<u8>,
    ) -> Vec<Vec<u8>> {
        let (dst, dst_mac) = self.destination();
        let p = self.ip_packet(src, dst, proto, &payload);
        let hl = usize::from(p[0] & 0x0f) * 4;
        let data = &p[hl..];
        let small = data.len() + hl <= 1500 && !self.pct(8);
        if small || data.is_empty() {
            return vec![eth(dst_mac, src_mac, 0x0800, &p)];
        }
        let chunk = 8 * (1 + self.r(185) as usize);
        let mut pieces = Vec::new();
        let mut off = 0;
        while off < data.len() {
            let n = chunk.min(data.len() - off);
            pieces.push((off, n, off + n < data.len()));
            off += n;
        }
        if pieces.len() > 1 && self.pct(30) {
            let (i, j) =
                (self.r(pieces.len() as u64), self.r(pieces.len() as u64));
            pieces.swap(i as usize, j as usize);
        }
        if self.pct(10) {
            let i = self.r(pieces.len() as u64) as usize;
            pieces.push(pieces[i]);
        }
        if pieces.len() > 1 && self.pct(5) {
            let i = self.r(pieces.len() as u64) as usize;
            pieces.remove(i);
        }
        if self.pct(5) {
            let i = self.r(pieces.len() as u64) as usize;
            pieces[i].0 = pieces[i].0.saturating_sub(8);
        }
        let mut out = Vec::new();
        for (off, n, more) in pieces.into_iter().take(48) {
            let n = n.min(data.len().saturating_sub(off));
            let mut f = p[..hl].to_vec();
            f.extend_from_slice(&data[off..off + n]);
            put16(&mut f, 2, (hl + n) as u16);
            let flags = (off / 8) as u16 | if more { 0x2000 } else { 0 };
            put16(&mut f, 6, flags);
            ip_checksum(&mut f);
            out.push(eth(dst_mac, src_mac, 0x0800, &f));
        }
        out
    }

    /// TCP options: Linux's SYN set, or a random sequence of kinds.
    fn tcp_options(&mut self, syn: bool) -> Vec<u8> {
        if syn && self.pct(70) {
            return vec![
                2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
            ];
        }
        if !self.pct(20) {
            return Vec::new();
        }
        let mut o = Vec::new();
        while o.len() < 40 && self.pct(80) {
            match self.r(8) {
                0 => o.push(1),
                1 => o.extend_from_slice(&[2, 4, 0x05, 0xb4]),
                2 => o.extend_from_slice(&[3, 3, self.r(20) as u8]),
                3 => o.extend_from_slice(&[4, 2]),
                4 => {
                    let n = 1 + self.r(4) as usize;
                    o.extend_from_slice(&[5, 2 + 8 * n as u8]);
                    let b = self.bytes(8 * n);
                    o.extend_from_slice(&b);
                }
                5 => {
                    o.extend_from_slice(&[8, 10]);
                    let b = self.bytes(8);
                    o.extend_from_slice(&b);
                }
                6 => o.push(0),
                _ => {
                    let k = self.r(256) as u8;
                    let l = self.r(12) as u8;
                    o.extend_from_slice(&[k, l]);
                }
            }
        }
        o.resize(o.len().div_ceil(4) * 4, 0);
        o.truncate(40);
        o
    }

    fn tcp_any(&mut self, src: Ipv4Addr) -> Vec<u8> {
        let known: Vec<usize> = (0..self.conns.len())
            .filter(|&i| self.conns[i].remote.0 == src)
            .collect();
        if !known.is_empty() && self.pct(75) {
            let i = known[self.r(known.len() as u64) as usize];
            return self.tcp_on(i);
        }
        let port = if self.pct(85) {
            80
        } else {
            self.r(65536) as u16
        };
        let sport = 1024 + self.r(60000) as u16;
        let seq = self.rng.next_u64() as u32;
        let (flags, ack) = if self.pct(80) {
            (segment::SYN, 0)
        } else {
            (self.r(256) as u8, self.rng.next_u64() as u32)
        };
        let o = self.tcp_options(flags & segment::SYN != 0);
        let n = if self.pct(90) { 0 } else { self.size() };
        let d = self.bytes(n);
        tcp_segment((src, sport), (US, port), seq, ack, flags, 64240, &o, &d)
    }

    /// A segment on a connection rnet has: in the window mostly.
    fn tcp_on(&mut self, i: usize) -> Vec<u8> {
        let c = self.conns[i].clone();
        let near = |g: &mut Gen, v: u32| -> u32 {
            match g.r(20) {
                0..=13 => v,
                14 => v.wrapping_sub(1),
                15 => v.wrapping_add(1),
                16 => v.wrapping_add(g.r(70000) as u32),
                17 => v.wrapping_sub(g.r(70000) as u32),
                _ => g.rng.next_u64() as u32,
            }
        };
        let syn_sent = c.peer_next == 0;
        let (mut seq, ack) = (near(self, c.peer_next), near(self, c.rnet_next));
        let a = segment::ACK;
        let flags = match self.r(100) {
            _ if syn_sent && self.pct(70) => segment::SYN | a,
            0..=29 => a,
            30..=64 => segment::PSH | a,
            65..=72 => segment::FIN | a,
            73..=77 => segment::RST,
            78..=80 => segment::RST | a,
            81..=83 => segment::SYN,
            84..=86 => segment::SYN | a,
            _ => self.r(256) as u8,
        };
        if flags & segment::SYN != 0 && syn_sent {
            seq = self.rng.next_u64() as u32;
        }
        let n = if flags & segment::PSH != 0 || self.pct(10) {
            self.size().min(if self.pct(90) { 1460 } else { 4000 })
        } else {
            0
        };
        let d = self.bytes(n);
        let win = match self.r(20) {
            0 => 0,
            1 => self.r(65536) as u16,
            _ => 65535,
        };
        let o = self.tcp_options(flags & segment::SYN != 0);
        let (src, dst) = (c.remote, (US, c.local_port));
        tcp_segment(src, dst, seq, ack, flags, win, &o, &d)
    }

    fn icmp_any(&mut self, src: Ipv4Addr) -> Vec<u8> {
        match self.r(100) {
            0..=39 => {
                let n = self.size();
                let data = self.bytes(n);
                let (id, seq) = (self.r(65536) as u16, self.r(100) as u16);
                let mut m = vec![0u8; 8 + n];
                rnet::icmp::write_echo(&mut m, 8, id, seq, &data);
                m
            }
            40..=49 => {
                let id = self.ping_ident.unwrap_or(self.r(65536) as u16);
                let mut m = vec![0u8; 8 + 9];
                rnet::icmp::write_echo(&mut m, 0, id, 1, b"rnet-fuzz");
                m
            }
            50..=89 => self.icmp_error(src),
            _ => {
                let ty = self.r(256) as u8;
                let code = self.r(16) as u8;
                let n = self.r(64) as usize;
                let b = self.bytes(n);
                icmp_message(ty, code, self.rng.next_u64() as u32, &b)
            }
        }
    }

    /// An error quoting a packet rnet could have sent.
    fn icmp_error(&mut self, src: Ipv4Addr) -> Vec<u8> {
        let (ty, code) = match self.r(10) {
            0..=6 => (3, self.r(16) as u8),
            7 | 8 => (11, self.r(2) as u8),
            _ => ([4, 5, 12][self.r(3) as usize], self.r(4) as u8),
        };
        let to = if self.pct(80) { src } else { PEER };
        let l4 = match self.r(4) {
            0 => udp_datagram((US, 7), (to, self.r(65536) as u16), b"x"),
            1 if !self.conns.is_empty() => {
                let i = self.r(self.conns.len() as u64) as usize;
                let c = self.conns[i].clone();
                let seq = c.rnet_next.wrapping_sub(self.r(3) as u32);
                let (l, r) = ((US, c.local_port), c.remote);
                tcp_segment(l, r, seq, c.peer_next, 0x10, 65535, &[], &[])
            }
            2 => {
                let id = self.ping_ident.unwrap_or(0);
                let mut m = vec![0u8; 8 + 9];
                rnet::icmp::write_echo(&mut m, 8, id, 1, b"rnet-fuzz");
                m
            }
            _ => {
                let n = self.r(40) as usize;
                self.bytes(n)
            }
        };
        let to = if self.pct(90) { to } else { US };
        let proto = [17, 6, 1, self.r(256) as u8][self.r(4) as usize];
        let mut q = self.ip_packet(US, to, proto, &l4);
        let cut = match self.r(10) {
            0..=5 => 28,
            6..=8 => q.len(),
            _ => self.r(28) as usize,
        };
        q.truncate(cut.min(q.len()).min(548));
        let rest = if ty == 3 && code == 4 { 1400 } else { 0 };
        icmp_message(ty, code, rest, &q)
    }

    /// One input for a target: for a parser, the bytes of its layer; for
    /// `frag`, fragment records; for `stack`, a session that ran against
    /// a stack so the generator could learn as it went.
    pub fn input(&mut self, target: &str) -> Vec<u8> {
        let mut v = match target {
            "stack" => {
                let n = 1 + self.r(48) as usize;
                return self.session(n).0;
            }
            "frag" => return self.frag_records(),
            "eth" | "trace" => self.frames().remove(0),
            "arp" => self.arp_any(PEER, PEER_MAC)[14..].to_vec(),
            "ipv4" => {
                let f = self.frames().remove(0);
                f.get(14..).unwrap_or(&[]).to_vec()
            }
            "icmp" => self.icmp_any(SRC),
            "udp" => {
                let n = self.size().min(1472);
                let d = self.bytes(n);
                udp_datagram((SRC, 40000), (DST, 7), &d)
            }
            "tcp" => {
                let syn = self.pct(50);
                let o = self.tcp_options(syn);
                let n = if self.pct(70) {
                    0
                } else {
                    self.r(100) as usize
                };
                let d = self.bytes(n);
                let f = self.r(256) as u8;
                let s = self.rng.next_u64() as u32;
                tcp_segment((SRC, 40000), (DST, 80), s, 7, f, 65535, &o, &d)
            }
            t => panic!("no target {t}"),
        };
        match self.r(10) {
            0..=2 => self.flip(&mut v, 8),
            3 => {
                let n = self.r(v.len() as u64 + 1) as usize;
                v.truncate(n);
            }
            _ => {}
        }
        v
    }

    fn frag_records(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..1 + self.r(3) {
            let id = self.r(8) as u8;
            let len = 1 + self.r(20_000) as usize;
            let chunk = 8 * (1 + self.r(185) as usize);
            let mut pieces = Vec::new();
            let mut off = 0;
            while off < len {
                let n = chunk.min(len - off);
                pieces.push((off, n, off + n < len));
                off += n;
            }
            if pieces.len() > 1 && self.pct(40) {
                let i = self.r(pieces.len() as u64) as usize;
                let j = self.r(pieces.len() as u64) as usize;
                pieces.swap(i, j);
            }
            if self.pct(15) {
                let i = self.r(pieces.len() as u64) as usize;
                pieces.push(pieces[i]);
            }
            for (off, n, more) in pieces.into_iter().take(20) {
                let time = if self.pct(90) { 0 } else { self.r(8) as u8 };
                let ctl = u8::from(more) | id << 1 | time << 4;
                let mut b = ((off / 8) as u16).to_be_bytes().to_vec();
                let d = self.bytes(n);
                b.extend_from_slice(&d);
                record::push(&mut out, ctl, &b);
            }
        }
        out
    }

    /// Runs a session of `n` records against a fresh stack, learning from
    /// its answers. Returns the input (records) and the panic, if one
    /// happened.
    pub fn session(
        &mut self,
        n: usize,
    ) -> (Vec<u8>, Option<rnet_fuzz::crash::Crash>) {
        self.conns.clear();
        self.arp_asked.clear();
        self.queued.clear();
        self.ping_ident = None;
        let mut input = Vec::new();
        let mut run = None;
        let made = rnet_fuzz::crash::catch(|| {
            run = Some(StackRun::with_out(true));
        });
        let Some(mut r) = run else {
            return (input, made);
        };
        let out = std::mem::take(&mut r.out);
        quiet(|| self.learn(&out));
        for _ in 0..n {
            let (ctl, f) = quiet(|| self.record());
            record::push(&mut input, ctl, &f);
            if let Some(c) = rnet_fuzz::crash::catch(|| r.step(ctl, &f)) {
                return (input, Some(c));
            }
            let out = std::mem::take(&mut r.out);
            quiet(|| self.learn(&out));
        }
        let c = rnet_fuzz::crash::catch(|| r.finish());
        (input, c)
    }
}
