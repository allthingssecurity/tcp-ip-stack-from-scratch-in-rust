//! Ethernet II frames: 6 bytes destination, 6 bytes source, 2 bytes
//! EtherType, then the payload. The TAP device gives us frames without
//! the preamble and without the frame check sequence: the kernel's side
//! of the device never computes one.

use std::fmt;

pub const HEADER_LEN: usize = 14;
/// The smallest frame on the wire is 64 bytes with the 4-byte FCS, so 60
/// without it (IEEE 802.3 clause 3.2.8); shorter payloads are padded.
pub const MIN_FRAME: usize = 60;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const BROADCAST: MacAddr = MacAddr([0xff; 6]);
    pub const ZERO: MacAddr = MacAddr([0; 6]);

    pub fn is_broadcast(&self) -> bool {
        *self == Self::BROADCAST
    }

    /// The group bit: the lowest bit of the first byte (IEEE 802-2014
    /// 8.2). Broadcast is a group address too.
    pub fn is_multicast(&self) -> bool {
        self.0[0] & 1 == 1
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::str::FromStr for MacAddr {
    type Err = ();
    fn from_str(s: &str) -> Result<MacAddr, ()> {
        let mut m = [0u8; 6];
        let mut parts = s.split(':');
        for b in &mut m {
            let p = parts.next().ok_or(())?;
            if p.len() != 2 {
                return Err(());
            }
            *b = u8::from_str_radix(p, 16).map_err(|_| ())?;
        }
        match parts.next() {
            None => Ok(MacAddr(m)),
            Some(_) => Err(()),
        }
    }
}

/// A parsed Ethernet header and the payload after it, borrowed from the
/// frame.
#[derive(Debug, Clone, Copy)]
pub struct Frame<'a> {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: u16,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EthError {
    /// Shorter than the 14-byte header.
    Truncated,
    /// A length field (an IEEE 802.3 frame, values up to 1500) instead of
    /// an EtherType (Ethernet II, values from 0x0600 up).
    NotEthernetII,
}

impl<'a> Frame<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Frame<'a>, EthError> {
        let (hdr, payload) = b
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(EthError::Truncated)?;
        let mut dst = [0; 6];
        let mut src = [0; 6];
        dst.copy_from_slice(&hdr[0..6]);
        src.copy_from_slice(&hdr[6..12]);
        let ethertype = u16::from_be_bytes([hdr[12], hdr[13]]);
        if ethertype < 0x0600 {
            return Err(EthError::NotEthernetII);
        }
        Ok(Frame {
            dst: MacAddr(dst),
            src: MacAddr(src),
            ethertype,
            payload,
        })
    }
}

/// Writes the 14-byte header at the start of `out`.
pub fn write_header(out: &mut [u8], dst: MacAddr, src: MacAddr, ty: u16) {
    out[0..6].copy_from_slice(&dst.0);
    out[6..12].copy_from_slice(&src.0);
    out[12..14].copy_from_slice(&ty.to_be_bytes());
}

/// The frame length for a payload: header plus payload, padded to the
/// minimum. The padding bytes are zero (the transmit queue zeroes every
/// buffer it hands out).
pub fn frame_len(payload_len: usize) -> usize {
    (HEADER_LEN + payload_len).max(MIN_FRAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_an_arp_broadcast() {
        let mut f = [0u8; 42];
        f[..6].fill(0xff);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        f[12..14].copy_from_slice(&[0x08, 0x06]);
        let e = Frame::parse(&f).unwrap();
        assert!(e.dst.is_broadcast() && e.dst.is_multicast());
        assert_eq!(e.src.to_string(), "02:00:00:00:00:01");
        assert_eq!(e.ethertype, ETHERTYPE_ARP);
        assert_eq!(e.payload.len(), 28);
    }

    #[test]
    fn rejects_short_and_8023_frames() {
        assert_eq!(Frame::parse(&[0; 13]).unwrap_err(), EthError::Truncated);
        let mut f = [0u8; 60];
        f[12..14].copy_from_slice(&46u16.to_be_bytes());
        assert_eq!(Frame::parse(&f).unwrap_err(), EthError::NotEthernetII);
    }

    #[test]
    fn mac_from_str() {
        let m: MacAddr = "02:00:00:00:00:02".parse().unwrap();
        assert_eq!(m, MacAddr([2, 0, 0, 0, 0, 2]));
        assert!("02:00:00:00:00".parse::<MacAddr>().is_err());
        assert!("02:00:00:00:00:02:03".parse::<MacAddr>().is_err());
        assert!("2:00:00:00:00:02".parse::<MacAddr>().is_err());
        assert!(!m.is_multicast());
    }
}
