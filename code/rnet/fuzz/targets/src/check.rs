//! What every frame rnet sends must satisfy, whatever came in. The fuzzer
//! cannot know the right answer to a random frame, but it can check that
//! the answer is a well-formed frame from us, with correct checksums, and
//! that rnet never answers what RFC 1122 says a host must not answer.
//! Each `assert!` is on its own line, so each invariant is its own
//! signature in the crash list.

use rnet::arp::{ArpPacket, OP_REPLY, OP_REQUEST};
use rnet::eth::{self, Frame, MacAddr};
use rnet::icmp::{self, Message};
use rnet::ipv4::{self, Ipv4Header};
use rnet::tcp::segment::{Header as TcpHeader, RST};
use rnet::udp::UdpHeader;
use std::net::Ipv4Addr;

/// Who we are.
#[derive(Debug, Clone, Copy)]
pub struct Ctx {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    pub subnet_broadcast: Ipv4Addr,
    pub mtu: usize,
}

impl Ctx {
    pub fn new(cfg: &rnet::Config) -> Ctx {
        let mask = u32::MAX.checked_shl(32 - u32::from(cfg.prefix_len));
        let host = !mask.unwrap_or(0);
        Ctx {
            mac: cfg.mac,
            ip: cfg.ip,
            subnet_broadcast: Ipv4Addr::from(u32::from(cfg.ip) | host),
            mtu: cfg.mtu,
        }
    }

    pub fn is_broadcast(&self, a: Ipv4Addr) -> bool {
        a.is_broadcast() || a == self.subnet_broadcast
    }
}

/// True if `frame` is an IPv4 packet that came in as a broadcast: link
/// broadcast, or to a broadcast address. RFC 1122 3.2.2 forbids ICMP errors
/// about such packets; rnet's TCP drops segments to a broadcast, so it
/// must not answer one with a RST either.
pub fn input_is_broadcast(ctx: &Ctx, frame: &[u8]) -> bool {
    // Only IPv4: what rnet sends while handling an ARP frame are the
    // packets that waited for that address, not answers to the frame.
    let Ok(f) = Frame::parse(frame) else {
        return false;
    };
    if f.ethertype != eth::ETHERTYPE_IPV4 {
        return false;
    }
    let dst = f.payload.get(16..20);
    f.dst.is_multicast()
        || dst.is_some_and(|d| {
            ctx.is_broadcast(Ipv4Addr::new(d[0], d[1], d[2], d[3]))
        })
}

/// Checks one frame rnet sent. `to_broadcast`: it was sent while
/// handling a broadcast input.
pub fn frame(ctx: &Ctx, f: &[u8], to_broadcast: bool) {
    let n = f.len();
    assert!(n >= eth::MIN_FRAME, "frame shorter than 60 bytes: {n}");
    assert!(n <= ctx.mtu + eth::HEADER_LEN, "frame above the MTU: {n}");
    let e = match Frame::parse(f) {
        Ok(e) => e,
        Err(x) => panic!("our frame does not parse: {x:?}"),
    };
    assert!(e.src == ctx.mac, "frame not from our MAC: {}", e.src);
    match e.ethertype {
        eth::ETHERTYPE_ARP => arp(ctx, &e),
        eth::ETHERTYPE_IPV4 => ip(ctx, &e, to_broadcast),
        t => panic!("we sent ethertype {t:#06x}"),
    }
}

fn arp(ctx: &Ctx, e: &Frame) {
    let p = match ArpPacket::parse(e.payload) {
        Ok(p) => p,
        Err(x) => panic!("our ARP packet does not parse: {x:?}"),
    };
    assert!(p.sender_mac == ctx.mac, "ARP sender MAC not ours");
    assert!(p.sender_ip == ctx.ip, "ARP sender IP not ours");
    match p.op {
        OP_REQUEST => assert!(e.dst.is_broadcast(), "ARP request unicast"),
        OP_REPLY => assert!(e.dst == p.target_mac, "ARP reply misaddressed"),
        op => panic!("we sent ARP op {op}"),
    }
}

fn ip(ctx: &Ctx, e: &Frame, to_broadcast: bool) {
    let (h, payload) = match Ipv4Header::parse(e.payload) {
        Ok(x) => x,
        Err(x) => panic!("our IPv4 header does not parse: {x:?}"),
    };
    let total = usize::from(h.total_len);
    let padded = e.payload.len() == eth::MIN_FRAME - eth::HEADER_LEN;
    assert!(
        e.payload.len() == total || padded && total < e.payload.len(),
        "IP Total Length {total} for {} bytes",
        e.payload.len()
    );
    assert!(h.src == ctx.ip, "IP source not ours: {}", h.src);
    assert!(h.ttl > 0, "we sent TTL 0");
    let ip_broadcast = ctx.is_broadcast(h.dst);
    // RFC 1122 3.3.6: a link-layer broadcast "MUST" carry an IP broadcast
    // or multicast destination.
    assert!(
        !e.dst.is_multicast() || ip_broadcast || h.dst.is_multicast(),
        "RFC 1122 3.3.6: unicast IP {} in a link broadcast to {}",
        h.dst,
        e.dst
    );
    assert!(h.dst != ctx.ip, "we sent a packet to our own address");
    assert!(
        ipv4::is_unicast_host(h.dst) || ip_broadcast,
        "we sent a packet to {}",
        h.dst
    );
    if h.is_fragment() {
        let end = h.frag_offset + payload.len();
        assert!(end <= 65535, "fragment ends at {end}");
        let aligned = !h.more_fragments || payload.len() % 8 == 0;
        assert!(aligned, "fragment of {} bytes with MF", payload.len());
        // The transport checksum covers the whole datagram: nothing more
        // to check in one piece.
        return;
    }
    match h.proto {
        ipv4::PROTO_ICMP => icmp_out(ctx, &h, payload, to_broadcast),
        ipv4::PROTO_UDP => {
            let r = UdpHeader::parse(payload, h.src, h.dst);
            let (u, _) = r.unwrap_or_else(|x| panic!("our UDP: {x:?}"));
            assert!(u.checksum != 0, "we sent UDP without a checksum");
        }
        ipv4::PROTO_TCP => {
            let r = TcpHeader::parse_checked(payload, h.src, h.dst);
            let (t, data) = r.unwrap_or_else(|x| panic!("our TCP: {x:?}"));
            if t.has(RST) {
                assert!(data.is_empty(), "RST with {} bytes", data.len());
                assert!(!to_broadcast, "RST in answer to a broadcast");
            }
        }
        p => panic!("we sent IP protocol {p}"),
    }
}

fn icmp_out(ctx: &Ctx, h: &Ipv4Header, b: &[u8], to_broadcast: bool) {
    let m = Message::parse(b).unwrap_or_else(|x| panic!("our ICMP: {x:?}"));
    match m {
        Message::EchoReply { .. } => {
            assert!(!to_broadcast, "echo reply to a broadcast ping");
        }
        Message::EchoRequest { .. } => {}
        Message::Error {
            ty, code, original, ..
        } => {
            let what = format!("ICMP {ty}/{code}");
            assert!(!to_broadcast, "RFC 1122 3.2.2: {what} about a broadcast");
            let n = original.len();
            assert!(n >= ipv4::HEADER_LEN, "{what} quotes {n} bytes");
            let max = icmp::MAX_ERROR_PACKET - ipv4::HEADER_LEN;
            assert!(n + icmp::HEADER_LEN <= max, "{what} quotes {n} bytes");
            let addr = |at: usize| {
                let a = &original[at..at + 4];
                Ipv4Addr::new(a[0], a[1], a[2], a[3])
            };
            let (src, dst) = (addr(12), addr(16));
            assert!(src == h.dst, "{what} to {} about {src}'s packet", h.dst);
            // A packet to a broadcast or to someone else never gets an
            // error from us (RFC 1122 3.2.2).
            assert!(dst == ctx.ip, "{what} about a packet to {dst}");
            let off =
                (u16::from(original[6]) << 8 | u16::from(original[7])) & 0x1fff;
            assert!(off == 0, "{what} about a later fragment");
            let ihl = usize::from(original[0] & 0x0f) * 4;
            if original[9] == ipv4::PROTO_ICMP
                && let Some(&t) = original.get(ihl)
            {
                // RFC 1122 3.2.2: never an error about an error.
                assert!(
                    !matches!(t, 3 | 4 | 5 | 11 | 12),
                    "{what} about ICMP error type {t}"
                );
            }
        }
        Message::Other { ty, code } => panic!("we sent ICMP {ty}/{code}"),
    }
}
