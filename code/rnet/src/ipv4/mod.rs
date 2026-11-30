//! The IPv4 header (RFC 791 3.1), the routing table and fragments.
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |Version|  IHL  |    DSCP/ECN   |          Total Length         |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |         Identification        |Flags|      Fragment Offset    |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |  Time to Live |    Protocol   |         Header Checksum       |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                       Source Address                          |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                    Destination Address                        |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

pub mod frag;
pub mod route;

use crate::checksum;
use crate::wire::{be16, ip, put_ip, put16};
use std::net::Ipv4Addr;

pub const HEADER_LEN: usize = 20;
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

const FLAG_DF: u16 = 0x4000;
const FLAG_MF: u16 = 0x2000;

/// A parsed header. `header_len` includes options, which rnet accepts and
/// ignores (it sends none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    pub header_len: usize,
    pub tos: u8,
    pub total_len: u16,
    pub id: u16,
    pub dont_fragment: bool,
    pub more_fragments: bool,
    /// Offset of this fragment's data in the original datagram, in bytes
    /// (the field counts 8-byte units).
    pub frag_offset: usize,
    pub ttl: u8,
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv4Error {
    Truncated,
    Version,
    /// IHL below 5, or longer than the packet.
    HeaderLen,
    /// Total Length below the header or beyond the bytes we got.
    TotalLen,
    Checksum,
}

impl Ipv4Header {
    /// Parses and checks a header; returns it with the payload, cut to
    /// Total Length (Ethernet pads short frames, and the padding is not
    /// part of the packet).
    pub fn parse(b: &[u8]) -> Result<(Ipv4Header, &[u8]), Ipv4Error> {
        let first = *b.first().ok_or(Ipv4Error::Truncated)?;
        if first >> 4 != 4 {
            return Err(Ipv4Error::Version);
        }
        let header_len = usize::from(first & 0x0f) * 4;
        if header_len < HEADER_LEN || header_len > b.len() {
            return Err(Ipv4Error::HeaderLen);
        }
        let total_len = be16(b, 2).ok_or(Ipv4Error::Truncated)?;
        let total = usize::from(total_len);
        if total < header_len || total > b.len() {
            return Err(Ipv4Error::TotalLen);
        }
        // RFC 1071: a header with a correct checksum sums to zero.
        if checksum::checksum(&b[..header_len]) != 0 {
            return Err(Ipv4Error::Checksum);
        }
        let flags = be16(b, 6).ok_or(Ipv4Error::Truncated)?;
        let h = Ipv4Header {
            header_len,
            tos: b[1],
            total_len,
            id: be16(b, 4).ok_or(Ipv4Error::Truncated)?,
            dont_fragment: flags & FLAG_DF != 0,
            more_fragments: flags & FLAG_MF != 0,
            frag_offset: usize::from(flags & 0x1fff) * 8,
            ttl: b[8],
            proto: b[9],
            src: ip(b, 12).ok_or(Ipv4Error::Truncated)?,
            dst: ip(b, 16).ok_or(Ipv4Error::Truncated)?,
        };
        Ok((h, &b[header_len..total]))
    }

    /// True for every fragment of a fragmented datagram.
    pub fn is_fragment(&self) -> bool {
        self.more_fragments || self.frag_offset != 0
    }

    pub fn payload_len(&self) -> usize {
        usize::from(self.total_len).saturating_sub(self.header_len)
    }

    /// A 20-byte header for `payload_len` bytes of payload.
    pub fn new(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: u8,
        ttl: u8,
        payload_len: usize,
    ) -> Ipv4Header {
        Ipv4Header {
            header_len: HEADER_LEN,
            tos: 0,
            total_len: (HEADER_LEN + payload_len) as u16,
            id: 0,
            dont_fragment: false,
            more_fragments: false,
            frag_offset: 0,
            ttl,
            proto,
            src,
            dst,
        }
    }

    /// Writes a 20-byte header (no options) with its checksum.
    pub fn write(&self, out: &mut [u8]) {
        out[0] = 0x45;
        out[1] = self.tos;
        put16(out, 2, self.total_len);
        put16(out, 4, self.id);
        let mut flags = (self.frag_offset / 8) as u16 & 0x1fff;
        if self.dont_fragment {
            flags |= FLAG_DF;
        }
        if self.more_fragments {
            flags |= FLAG_MF;
        }
        put16(out, 6, flags);
        out[8] = self.ttl;
        out[9] = self.proto;
        put16(out, 10, 0);
        put_ip(out, 12, self.src);
        put_ip(out, 16, self.dst);
        let c = checksum::checksum(&out[..HEADER_LEN]);
        put16(out, 10, c);
    }
}

/// Decrements the TTL of the header at the start of `pkt` and patches the
/// checksum incrementally (RFC 1624), the way a router does it for every
/// packet it forwards. The TTL shares a 16-bit word with the protocol.
/// Returns the new TTL, or `None` if the packet must not be forwarded.
pub fn decrement_ttl(pkt: &mut [u8]) -> Option<u8> {
    let ttl = *pkt.get(8)?;
    if ttl <= 1 || pkt.len() < HEADER_LEN {
        return None;
    }
    let old = u16::from_be_bytes([pkt[8], pkt[9]]);
    pkt[8] = ttl - 1;
    let new = u16::from_be_bytes([pkt[8], pkt[9]]);
    let hc = u16::from_be_bytes([pkt[10], pkt[11]]);
    put16(pkt, 10, checksum::update(hc, old, new));
    Some(ttl - 1)
}

/// Addresses that do not name a single host (RFC 1122 3.2.2: never answer
/// these with an ICMP error): zero, loopback, broadcast, multicast,
/// class E.
pub fn is_unicast_host(a: Ipv4Addr) -> bool {
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_broadcast()
        || a.is_multicast()
        || a.octets()[0] >= 240)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The header of an echo request as the kernel's ping sends it.
    const PING: [u8; 20] = [
        0x45, 0x00, 0x00, 0x54, 0x6c, 0x2d, 0x40, 0x00, 0x40, 0x01, 0xba, 0x79,
        0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
    ];

    fn packet() -> Vec<u8> {
        let mut p = PING.to_vec();
        p.resize(84, 0xab);
        p
    }

    #[test]
    fn parse_real_header() {
        let p = packet();
        let (h, payload) = Ipv4Header::parse(&p).unwrap();
        assert_eq!((h.ttl, h.proto, h.id), (64, PROTO_ICMP, 0x6c2d));
        assert!(h.dont_fragment && !h.is_fragment());
        assert_eq!(h.src, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(payload.len(), 64);
        let mut out = [0u8; 20];
        h.write(&mut out);
        assert_eq!(out, PING);
    }

    #[test]
    fn padding_is_cut_and_lies_are_caught() {
        let mut p = packet();
        p.extend_from_slice(&[0; 6]); // Ethernet padding
        assert_eq!(Ipv4Header::parse(&p).unwrap().1.len(), 64);
        let mut bad = packet();
        bad[3] = 0xff; // Total Length 0x54 -> 0xff, longer than the data
        assert_eq!(Ipv4Header::parse(&bad), Err(Ipv4Error::TotalLen));
        let mut bad = packet();
        bad[0] = 0x44; // IHL 4
        assert_eq!(Ipv4Header::parse(&bad), Err(Ipv4Error::HeaderLen));
        let mut bad = packet();
        bad[8] = 63; // TTL changed, checksum not
        assert_eq!(Ipv4Header::parse(&bad), Err(Ipv4Error::Checksum));
        assert_eq!(Ipv4Header::parse(&[0x60]), Err(Ipv4Error::Version));
        assert_eq!(Ipv4Header::parse(&[]), Err(Ipv4Error::Truncated));
    }

    #[test]
    fn ttl_decrement_keeps_checksum_valid() {
        let mut p = packet();
        for want in (1..64).rev() {
            assert_eq!(decrement_ttl(&mut p), Some(want));
            assert!(Ipv4Header::parse(&p).is_ok(), "ttl {want}");
        }
        assert_eq!(decrement_ttl(&mut p), None);
    }

    #[test]
    fn host_addresses() {
        assert!(is_unicast_host(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!is_unicast_host(Ipv4Addr::BROADCAST));
        assert!(!is_unicast_host(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_unicast_host(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_unicast_host(Ipv4Addr::new(250, 0, 0, 1)));
    }
}
