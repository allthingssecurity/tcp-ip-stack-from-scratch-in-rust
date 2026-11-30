//! The input format of the targets that take a sequence (`stack`,
//! `frag`): records of one control byte, a 16-bit big-endian length and
//! that many bytes. A length longer than what is left takes what is left,
//! so every byte string is a valid input: a fuzzer that flips a length
//! byte gets a shorter frame, not a rejected input.

use rnet::checksum;

/// At most this many records per input: it bounds the time one input
/// can take, whatever the fuzzer feeds.
pub const MAX_RECORDS: usize = 64;

#[derive(Debug, Clone, Copy)]
pub struct Record<'a> {
    pub ctl: u8,
    pub bytes: &'a [u8],
}

pub fn records(mut data: &[u8]) -> impl Iterator<Item = Record<'_>> {
    std::iter::from_fn(move || {
        let (&ctl, rest) = data.split_first()?;
        let (len, rest) = match rest {
            [hi, lo, rest @ ..] => (usize::from(*hi) << 8 | *lo as usize, rest),
            _ => (rest.len(), &rest[rest.len()..]),
        };
        let n = len.min(rest.len());
        let (bytes, rest) = rest.split_at(n);
        data = rest;
        Some(Record { ctl, bytes })
    })
    .take(MAX_RECORDS)
}

/// Appends one record to `out`.
pub fn push(out: &mut Vec<u8>, ctl: u8, bytes: &[u8]) {
    let n = bytes.len().min(0xffff);
    out.push(ctl);
    out.extend_from_slice(&(n as u16).to_be_bytes());
    out.extend_from_slice(&bytes[..n]);
}

fn be16(b: &[u8], at: usize) -> usize {
    usize::from(b[at]) << 8 | usize::from(b[at + 1])
}

fn put(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

/// Rewrites the checksums of an Ethernet frame carrying IPv4: the header
/// checksum, and for an unfragmented packet the ICMP, UDP or TCP one. A
/// coverage-guided fuzzer cannot guess a 16-bit sum, so without this
/// almost every mutated packet would stop at the first checksum check.
/// The control byte decides, so wrong checksums are still tried.
pub fn fix_checksums(f: &mut [u8]) {
    if f.len() < 34 || f[12..14] != [0x08, 0x00] {
        return;
    }
    let ip = &mut f[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ip[0] >> 4 != 4 || ihl < 20 || ihl > ip.len() {
        return;
    }
    put(ip, 10, 0);
    let c = checksum::checksum(&ip[..ihl]);
    put(ip, 10, c);
    let total = be16(ip, 2);
    let fragment = be16(ip, 6) & 0x3fff != 0;
    if total < ihl || total > ip.len() || fragment {
        return;
    }
    let addr = |at: usize| {
        std::net::Ipv4Addr::new(ip[at], ip[at + 1], ip[at + 2], ip[at + 3])
    };
    let (src, dst, proto) = (addr(12), addr(16), ip[9]);
    let l4 = &mut ip[ihl..total];
    match proto {
        1 if l4.len() >= 8 => {
            put(l4, 2, 0);
            let c = checksum::checksum(l4);
            put(l4, 2, c);
        }
        17 if l4.len() >= 8 => {
            let len = be16(l4, 4);
            // Zero means "no checksum" (RFC 768): leave it for the
            // fuzzer to try.
            if len < 8 || len > l4.len() || be16(l4, 6) == 0 {
                return;
            }
            put(l4, 6, 0);
            let s = checksum::pseudo_header(src, dst, 17, len as u16);
            let c = checksum::finish(checksum::add(s, &l4[..len]));
            put(l4, 6, if c == 0 { 0xffff } else { c });
        }
        6 if l4.len() >= 20 => {
            put(l4, 16, 0);
            let s = checksum::pseudo_header(src, dst, 6, l4.len() as u16);
            let c = checksum::finish(checksum::add(s, l4));
            put(l4, 16, c);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_string_is_records() {
        let mut v = Vec::new();
        push(&mut v, 7, b"abc");
        push(&mut v, 9, b"");
        v.extend_from_slice(&[1, 0xff, 0xff, b'x']);
        let r: Vec<_> = records(&v).map(|r| (r.ctl, r.bytes)).collect();
        assert_eq!(r, [(7, &b"abc"[..]), (9, b""), (1, b"x")]);
        assert_eq!(records(&[5, 0]).count(), 1);
    }
}
