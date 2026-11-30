//! The TCP header (RFC 9293 3.1) and its options (3.2).
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-------------------------------+-------------------------------+
//! |          Source Port          |       Destination Port        |
//! +-------------------------------+-------------------------------+
//! |                        Sequence Number                        |
//! +---------------------------------------------------------------+
//! |                    Acknowledgment Number                      |
//! +-------+-------+-+-+-+-+-+-+-+-+-------------------------------+
//! |  Data |       |C|E|U|A|P|R|S|F|                               |
//! | Offset| Rsrvd |W|C|R|C|S|S|Y|I|            Window             |
//! |       |       |R|E|G|K|H|T|N|N|                               |
//! +-------+-------+-+-+-+-+-+-+-+-+-------------------------------+
//! |           Checksum            |         Urgent Pointer        |
//! +-------------------------------+-------------------------------+
//! |                    Options (0 to 40 bytes)                    |
//! ```
//!
//! The parser is the first code to touch bytes from the network, so it
//! never panics (chapter 17 fuzzes it): every read is bounds-checked and a
//! malformed option ends option parsing instead of failing the segment,
//! as Linux's `tcp_parse_options` does.

use super::Seq;
use crate::checksum;
use crate::ipv4::PROTO_TCP;
use crate::wire::{be16, be32, put16, put32};
use std::net::Ipv4Addr;

pub const HEADER_LEN: usize = 20;
/// The data offset field counts 32-bit words in 4 bits: 60 bytes at most.
pub const MAX_HEADER_LEN: usize = 60;
/// Room for options: 40 bytes.
pub const MAX_OPTIONS_LEN: usize = MAX_HEADER_LEN - HEADER_LEN;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;
pub const ECE: u8 = 0x40;
pub const CWR: u8 = 0x80;

// Option kinds (RFC 9293 3.2; RFC 7323; RFC 2018).
const OPT_EOL: u8 = 0;
const OPT_NOP: u8 = 1;
const OPT_MSS: u8 = 2;
const OPT_WSCALE: u8 = 3;
const OPT_SACK_OK: u8 = 4;
const OPT_SACK: u8 = 5;
const OPT_TS: u8 = 8;

/// The options rnet understands. Unknown ones are skipped by their length
/// (RFC 9293 3.2, MUST-6 and MUST-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// Maximum segment size the sender can receive (SYN only).
    pub mss: Option<u16>,
    /// Window scale shift (RFC 7323 2.2, SYN only; chapter 9).
    pub window_scale: Option<u8>,
    /// SACK permitted (RFC 2018 2, SYN only; chapter 12).
    pub sack_permitted: bool,
    /// TSval and TSecr (RFC 7323 3.2; chapter 12).
    pub timestamps: Option<(u32, u32)>,
    /// SACK blocks (RFC 2018 3): left and right edges, `sack_len` used.
    pub sack: [(Seq, Seq); 4],
    pub sack_len: u8,
}

impl Options {
    pub fn sack_blocks(&self) -> &[(Seq, Seq)] {
        &self.sack[..usize::from(self.sack_len).min(4)]
    }

    /// Bytes these options take on the wire, padded to 4 (the layout
    /// `write_options` produces, which is Linux's).
    pub fn wire_len(&self) -> usize {
        let blocks = self.sack_fit();
        let sack = if blocks > 0 { 4 + 8 * blocks } else { 0 };
        self.wire_len_without_sack() + sack
    }

    /// How many of the SACK blocks `write` sends: those that fit in the
    /// 40 bytes beside the other options (3 next to a timestamp, as in
    /// Linux's tcp_established_options). A parsed segment can hold
    /// combinations that take more room in this layout than in the
    /// sender's (chapter 17's fuzzer found timestamps, MSS and 3 blocks
    /// in 40 bytes, 44 in ours); the data offset cannot describe more.
    pub fn sack_fit(&self) -> usize {
        let room = MAX_OPTIONS_LEN - self.wire_len_without_sack();
        let fit = room.saturating_sub(4) / 8;
        self.sack_blocks().len().min(fit)
    }

    fn wire_len_without_sack(&self) -> usize {
        let mut n = 0;
        if self.mss.is_some() {
            n += 4;
        }
        // sackOK fits in the two bytes before a timestamp; alone it is
        // padded with two NOPs.
        if self.timestamps.is_some() {
            n += 12;
        } else if self.sack_permitted {
            n += 4;
        }
        if self.window_scale.is_some() {
            n += 4;
        }
        n
    }
}

/// A parsed header. `header_len` includes the options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: Seq,
    pub ack: Seq,
    pub header_len: usize,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub urgent: u16,
    pub options: Options,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentError {
    Truncated,
    /// Data offset below 5 words, or beyond the segment.
    HeaderLen,
    Checksum,
}

impl Header {
    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// Parses a header without checking the checksum (the trace and the
    /// ICMP error path use this on bytes that may be cut short). Returns
    /// the header and the data after it.
    pub fn parse(b: &[u8]) -> Result<(Header, &[u8]), SegmentError> {
        let t = SegmentError::Truncated;
        let off = *b.get(12).ok_or(t)?;
        let header_len = usize::from(off >> 4) * 4;
        if header_len < HEADER_LEN {
            return Err(SegmentError::HeaderLen);
        }
        if header_len > b.len() {
            return Err(if b.len() < HEADER_LEN {
                t
            } else {
                SegmentError::HeaderLen
            });
        }
        let h = Header {
            src_port: be16(b, 0).ok_or(t)?,
            dst_port: be16(b, 2).ok_or(t)?,
            seq: Seq(be32(b, 4).ok_or(t)?),
            ack: Seq(be32(b, 8).ok_or(t)?),
            header_len,
            flags: *b.get(13).ok_or(t)?,
            window: be16(b, 14).ok_or(t)?,
            checksum: be16(b, 16).ok_or(t)?,
            urgent: be16(b, 18).ok_or(t)?,
            options: parse_options(&b[HEADER_LEN..header_len]),
        };
        Ok((h, &b[header_len..]))
    }

    /// Parses a segment and checks its checksum over the pseudo-header
    /// (RFC 9293 3.1, Figure 2). `b` is the whole IP payload.
    pub fn parse_checked(
        b: &[u8],
        src: Ipv4Addr,
        dst: Ipv4Addr,
    ) -> Result<(Header, &[u8]), SegmentError> {
        let len =
            u16::try_from(b.len()).map_err(|_| SegmentError::HeaderLen)?;
        let s = checksum::pseudo_header(src, dst, PROTO_TCP, len);
        if checksum::finish(checksum::add(s, b)) != 0 {
            return Err(SegmentError::Checksum);
        }
        Header::parse(b)
    }

    /// Sequence space the segment occupies: its data plus one for SYN and
    /// one for FIN (RFC 9293 3.4, SEG.LEN).
    pub fn seg_len(&self, data_len: usize) -> u32 {
        let mut n = data_len as u32;
        if self.has(SYN) {
            n += 1;
        }
        if self.has(FIN) {
            n += 1;
        }
        n
    }
}

/// Reads the options area. A malformed option (length below 2, or longer
/// than what is left) ends parsing; known options of the wrong length are
/// ignored. Neither fails the segment.
pub fn parse_options(mut b: &[u8]) -> Options {
    let mut o = Options::default();
    while let Some(&kind) = b.first() {
        match kind {
            OPT_EOL => break,
            OPT_NOP => {
                b = &b[1..];
                continue;
            }
            _ => {}
        }
        let Some(&len) = b.get(1) else { break };
        let len = usize::from(len);
        if len < 2 || len > b.len() {
            break;
        }
        let body = &b[2..len];
        match (kind, body.len()) {
            (OPT_MSS, 2) => o.mss = be16(body, 0),
            (OPT_WSCALE, 1) => o.window_scale = Some(body[0]),
            (OPT_SACK_OK, 0) => o.sack_permitted = true,
            (OPT_TS, 8) => {
                if let (Some(v), Some(e)) = (be32(body, 0), be32(body, 4)) {
                    o.timestamps = Some((v, e));
                }
            }
            (OPT_SACK, n) if n >= 8 && n % 8 == 0 => {
                for (i, blk) in body.chunks_exact(8).take(4).enumerate() {
                    if let (Some(l), Some(r)) = (be32(blk, 0), be32(blk, 4)) {
                        o.sack[i] = (Seq(l), Seq(r));
                        o.sack_len = i as u8 + 1;
                    }
                }
            }
            _ => {} // unknown kind, or a known one of the wrong length
        }
        b = &b[len..];
    }
    o
}

/// Writes `o` in Linux's layout (MSS; sackOK and timestamps; NOP and
/// window scale; NOP, NOP and SACK blocks) into `out`, which is exactly
/// `o.wire_len()` bytes.
fn write_options(out: &mut [u8], o: &Options) {
    let mut at = 0;
    let mut put = |bytes: &[u8]| {
        out[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
    };
    if let Some(mss) = o.mss {
        let m = mss.to_be_bytes();
        put(&[OPT_MSS, 4, m[0], m[1]]);
    }
    match (o.timestamps, o.sack_permitted) {
        (Some((v, e)), sack_ok) => {
            if sack_ok {
                put(&[OPT_SACK_OK, 2]);
            } else {
                put(&[OPT_NOP, OPT_NOP]);
            }
            put(&[OPT_TS, 10]);
            put(&v.to_be_bytes());
            put(&e.to_be_bytes());
        }
        (None, true) => put(&[OPT_NOP, OPT_NOP, OPT_SACK_OK, 2]),
        (None, false) => {}
    }
    if let Some(ws) = o.window_scale {
        put(&[OPT_NOP, OPT_WSCALE, 3, ws]);
    }
    let blocks = &o.sack_blocks()[..o.sack_fit()];
    if !blocks.is_empty() {
        put(&[OPT_NOP, OPT_NOP, OPT_SACK, 2 + 8 * blocks.len() as u8]);
        for (l, r) in blocks {
            put(&l.0.to_be_bytes());
            put(&r.0.to_be_bytes());
        }
    }
}

/// Bytes a segment with these options and `data_len` bytes of data takes.
pub fn segment_len(o: &Options, data_len: usize) -> usize {
    HEADER_LEN + o.wire_len() + data_len
}

/// Writes header, options and `data` into `out` (exactly
/// `segment_len(&h.options, data.len())` bytes) with the checksum filled
/// in. `h.header_len` and `h.checksum` are ignored.
pub fn write(
    out: &mut [u8],
    h: &Header,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    data: &[u8],
) {
    let hl = HEADER_LEN + h.options.wire_len();
    put16(out, 0, h.src_port);
    put16(out, 2, h.dst_port);
    put32(out, 4, h.seq.0);
    put32(out, 8, h.ack.0);
    out[12] = ((hl / 4) as u8) << 4;
    out[13] = h.flags;
    put16(out, 14, h.window);
    put16(out, 16, 0);
    put16(out, 18, h.urgent);
    write_options(&mut out[HEADER_LEN..hl], &h.options);
    out[hl..hl + data.len()].copy_from_slice(data);
    let len = (hl + data.len()) as u16;
    let s = checksum::pseudo_header(src, dst, PROTO_TCP, len);
    let c = checksum::finish(checksum::add(s, &out[..hl + data.len()]));
    put16(out, 16, c);
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 3, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 3, 2);

    // The kernel's SYN from results/raw/ref-a-handshake.txt: 10.0.3.1.37522
    // > 10.0.3.2.5001, seq 2657094779, win 64240, options [mss 1460,
    // sackOK,TS val 1516977523 ecr 0,nop,wscale 10], cksum 0x4a34.
    const LINUX_SYN: [u8; 40] = [
        0x92, 0x92, 0x13, 0x89, 0x9e, 0x60, 0x0c, 0x7b, 0, 0, 0, 0, 0xa0, 0x02,
        0xfa, 0xf0, 0x4a, 0x34, 0, 0, 0x02, 0x04, 0x05, 0xb4, 0x04, 0x02, 0x08,
        0x0a, 0x5a, 0x6b, 0x3d, 0x73, 0, 0, 0, 0, 0x01, 0x03, 0x03, 0x0a,
    ];

    #[test]
    fn parses_the_kernels_syn() {
        let (h, data) = Header::parse_checked(&LINUX_SYN, A, B).unwrap();
        assert_eq!((h.src_port, h.dst_port), (37522, 5001));
        assert_eq!(h.seq, Seq(2657094779));
        assert_eq!((h.flags, h.window, h.header_len), (SYN, 64240, 40));
        let o = h.options;
        assert_eq!(o.mss, Some(1460));
        assert!(o.sack_permitted);
        assert_eq!(o.timestamps, Some((1516977523, 0)));
        assert_eq!(o.window_scale, Some(10));
        assert!(data.is_empty());
        assert_eq!(h.seg_len(0), 1, "a SYN takes one sequence number");
        // Written back in the same layout, it is the same bytes.
        let mut out = [0u8; 40];
        write(&mut out, &h, A, B, &[]);
        assert_eq!(out, LINUX_SYN);
        // The pseudo-header is covered.
        let other = Ipv4Addr::new(10, 0, 3, 3);
        assert_eq!(
            Header::parse_checked(&LINUX_SYN, A, other),
            Err(SegmentError::Checksum)
        );
    }

    #[test]
    fn options_round_trip() {
        let mut o = Options {
            mss: Some(1460),
            window_scale: Some(7),
            sack_permitted: true,
            ..Options::default()
        };
        o.sack[0] = (Seq(100), Seq(200));
        o.sack[1] = (Seq(u32::MAX - 5), Seq(10));
        o.sack_len = 2;
        let h = Header {
            src_port: 1,
            dst_port: 2,
            seq: Seq(7),
            ack: Seq(9),
            flags: ACK | PSH,
            window: 512,
            options: o,
            ..Header::default()
        };
        let mut out = vec![0u8; segment_len(&o, 3)];
        write(&mut out, &h, A, B, b"abc");
        let (p, data) = Header::parse_checked(&out, A, B).unwrap();
        assert_eq!(p.options, o);
        assert_eq!((p.seq, p.ack, p.flags), (h.seq, h.ack, h.flags));
        assert_eq!(data, b"abc");
        assert_eq!(p.header_len, 20 + 4 + 4 + 4 + 20);
    }

    /// Chapter 17's shrunk input (results/raw/ch17-crashes/tcp-b5edd21d
    /// 969c2cab.min): timestamps, MSS and 3 SACK blocks packed into 40
    /// bytes without padding. In Linux's layout they need 44; written
    /// back, the last block is left out and the header stays at 60.
    #[test]
    fn options_that_do_not_fit_lose_sack_blocks() {
        const PACKED: [u8; 60] = [
            0x9c, 0x40, 0x00, 0x50, 0x60, 0xf1, 0xb3, 0x57, 0x00, 0x00, 0x00,
            0x07, 0xf0, 0xf2, 0xff, 0xff, 0x6f, 0xea, 0x00, 0x00, 0x08, 0x0a,
            0xf2, 0x02, 0x00, 0x49, 0x26, 0xdf, 0x8f, 0x9e, 0x02, 0x04, 0x05,
            0xb4, 0x05, 0x1a, 0xaa, 0xfa, 0x94, 0x18, 0xef, 0x6d, 0x9c, 0x81,
            0x12, 0xab, 0x7f, 0x29, 0x44, 0x0b, 0xa4, 0x7b, 0x36, 0xcd, 0x62,
            0x41, 0x83, 0x0e, 0xba, 0xdb,
        ];
        let (h, data) = Header::parse(&PACKED).unwrap();
        let o = h.options;
        assert_eq!((h.header_len, data.len()), (60, 0));
        assert!(o.timestamps.is_some() && o.mss == Some(1460));
        assert_eq!((o.sack_blocks().len(), o.sack_fit()), (3, 2));
        assert_eq!(o.wire_len(), 12 + 4 + 4 + 16);
        let mut out = vec![0u8; segment_len(&o, 0)];
        write(&mut out, &h, A, B, &[]);
        let (p, _) = Header::parse_checked(&out, A, B).unwrap();
        assert_eq!(p.header_len, 56);
        assert_eq!(p.options.sack_blocks(), &o.sack_blocks()[..2]);
        // Without the timestamp all three fit.
        let o = Options {
            timestamps: None,
            ..o
        };
        assert_eq!(o.sack_fit(), 3);
    }

    #[test]
    fn malformed_options_end_parsing() {
        // MSS, then an option claiming length 1: parsing stops there.
        let o = parse_options(&[2, 4, 0x05, 0xb4, 30, 1, 3, 3, 7]);
        assert_eq!((o.mss, o.window_scale), (Some(1460), None));
        // Length beyond the end; wrong length for a known kind; unknown.
        assert_eq!(parse_options(&[2, 9, 0, 0]), Options::default());
        assert_eq!(parse_options(&[2, 3, 0]).mss, None);
        let o = parse_options(&[30, 4, 0xaa, 0xbb, 3, 3, 9, 0, 2, 4, 1, 1]);
        assert_eq!(o.window_scale, Some(9));
        assert_eq!(o.mss, None, "after EOL nothing is read");
    }

    #[test]
    fn bad_headers() {
        assert_eq!(Header::parse(&[0; 12]), Err(SegmentError::Truncated));
        let mut b = [0u8; 20];
        b[12] = 0x40; // 4 words
        assert_eq!(Header::parse(&b), Err(SegmentError::HeaderLen));
        b[12] = 0x60; // 24 bytes in a 20-byte segment
        assert_eq!(Header::parse(&b), Err(SegmentError::HeaderLen));
        b[12] = 0x50;
        assert!(Header::parse(&b).is_ok());
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut rng = crate::rng::Rng::new(17);
        for n in 0..20_000 {
            let len = n % 80;
            let mut b: Vec<u8> =
                (0..len).map(|_| rng.next_u64() as u8).collect();
            if len > 12 {
                b[12] = (b[12] & 0xf0).max(0x50);
            }
            let _ = Header::parse(&b);
            let _ = Header::parse_checked(&b, A, B);
            let _ = parse_options(&b);
        }
    }
}
