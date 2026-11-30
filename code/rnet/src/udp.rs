//! UDP (RFC 768): ports, a length and a checksum in front of the data,
//! nothing else.
//!
//! ```text
//! +-------------------------------+-------------------------------+
//! |          Source Port          |       Destination Port        |
//! +-------------------------------+-------------------------------+
//! |            Length             |           Checksum            |
//! +-------------------------------+-------------------------------+
//! ```

use crate::checksum;
use crate::ipv4::PROTO_UDP;
use crate::wire::{be16, put16};
use std::net::Ipv4Addr;

pub const HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    /// Header plus data, in bytes.
    pub len: u16,
    pub checksum: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpError {
    Truncated,
    /// Length below 8 or beyond the IP payload.
    Length,
    Checksum,
}

impl UdpHeader {
    /// Parses the datagram in an IP payload and checks its checksum
    /// against the pseudo-header. Returns the header and the data.
    pub fn parse(
        b: &[u8],
        src: Ipv4Addr,
        dst: Ipv4Addr,
    ) -> Result<(UdpHeader, &[u8]), UdpError> {
        let h = UdpHeader {
            src_port: be16(b, 0).ok_or(UdpError::Truncated)?,
            dst_port: be16(b, 2).ok_or(UdpError::Truncated)?,
            len: be16(b, 4).ok_or(UdpError::Truncated)?,
            checksum: be16(b, 6).ok_or(UdpError::Truncated)?,
        };
        let len = usize::from(h.len);
        if len < HEADER_LEN || len > b.len() {
            return Err(UdpError::Length);
        }
        let dgram = &b[..len];
        // RFC 768: "An all zero transmitted checksum value means that the
        // transmitter generated no checksum".
        if h.checksum != 0 {
            let s = checksum::pseudo_header(src, dst, PROTO_UDP, h.len);
            if checksum::finish(checksum::add(s, dgram)) != 0 {
                return Err(UdpError::Checksum);
            }
        }
        Ok((h, &dgram[HEADER_LEN..]))
    }
}

/// Writes header and data into `out` (exactly `HEADER_LEN + data.len()`
/// bytes) with the checksum filled in.
pub fn write(
    out: &mut [u8],
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    data: &[u8],
) {
    let len = (HEADER_LEN + data.len()) as u16;
    put16(out, 0, src.1);
    put16(out, 2, dst.1);
    put16(out, 4, len);
    put16(out, 6, 0);
    out[HEADER_LEN..].copy_from_slice(data);
    let s = checksum::pseudo_header(src.0, dst.0, PROTO_UDP, len);
    let mut c = checksum::finish(checksum::add(s, out));
    // A computed zero goes out as all ones; zero means "no checksum".
    if c == 0 {
        c = 0xffff;
    }
    put16(out, 6, c);
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    #[test]
    fn round_trip() {
        let mut b = vec![0u8; 8 + 5];
        write(&mut b, (A, 40000), (B, 7), b"hello");
        let (h, d) = UdpHeader::parse(&b, A, B).unwrap();
        assert_eq!((h.src_port, h.dst_port, h.len), (40000, 7, 13));
        assert_eq!(d, b"hello");
        // The pseudo-header is covered: another destination fails.
        let other = Ipv4Addr::new(10, 0, 0, 3);
        assert_eq!(UdpHeader::parse(&b, A, other), Err(UdpError::Checksum));
        b[6..8].fill(0); // no checksum at all is allowed
        assert!(UdpHeader::parse(&b, A, other).is_ok());
    }

    #[test]
    fn bad_lengths() {
        let mut b = vec![0u8; 13];
        write(&mut b, (A, 1), (B, 2), b"hello");
        assert_eq!(UdpHeader::parse(&b[..12], A, B), Err(UdpError::Length));
        assert_eq!(UdpHeader::parse(&b[..7], A, B), Err(UdpError::Truncated));
        b[4..6].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(UdpHeader::parse(&b, A, B), Err(UdpError::Length));
    }
}
