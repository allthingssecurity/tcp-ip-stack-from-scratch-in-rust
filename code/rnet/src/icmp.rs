//! ICMP (RFC 792): echo (ping) and the error messages a host sends and
//! reads. Every message starts with type, code and a checksum over the
//! whole message; the next four bytes depend on the type.
//!
//! ```text
//! +---------------+---------------+-------------------------------+
//! |     Type      |     Code      |           Checksum            |
//! +---------------+---------------+-------------------------------+
//! |  echo: Identifier, Sequence   |  errors: unused (or next MTU) |
//! +-------------------------------+-------------------------------+
//! |  echo: data ...    errors: IP header + data of the original   |
//! ```

use crate::checksum;
use crate::wire::{be16, be32, put16, put32};

pub const HEADER_LEN: usize = 8;
pub const ECHO_REPLY: u8 = 0;
pub const DEST_UNREACHABLE: u8 = 3;
pub const ECHO_REQUEST: u8 = 8;
pub const TIME_EXCEEDED: u8 = 11;

/// Destination Unreachable codes (RFC 792; RFC 1122 3.2.2.1).
pub const NET_UNREACHABLE: u8 = 0;
pub const HOST_UNREACHABLE: u8 = 1;
pub const PROTOCOL_UNREACHABLE: u8 = 2;
pub const PORT_UNREACHABLE: u8 = 3;
pub const FRAG_NEEDED: u8 = 4;
/// Time Exceeded codes.
pub const TTL_EXCEEDED: u8 = 0;
pub const REASSEMBLY_EXCEEDED: u8 = 1;

/// Total size we allow an ICMP error to reach, IP header included: the
/// 576 bytes every host must accept (RFC 791 3.1), as Linux does.
pub const MAX_ERROR_PACKET: usize = 576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message<'a> {
    EchoRequest {
        ident: u16,
        seq: u16,
        data: &'a [u8],
    },
    EchoReply {
        ident: u16,
        seq: u16,
        data: &'a [u8],
    },
    /// Destination Unreachable and Time Exceeded: `original` is the
    /// quoted IP header and the start of its data.
    Error {
        ty: u8,
        code: u8,
        /// Bytes 4..8: the next-hop MTU for "fragmentation needed".
        rest: u32,
        original: &'a [u8],
    },
    /// Any other type; RFC 1122 3.2.2: unknown types are silently
    /// discarded.
    Other { ty: u8, code: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpError {
    Truncated,
    Checksum,
}

impl<'a> Message<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Message<'a>, IcmpError> {
        let hdr = b.get(..HEADER_LEN).ok_or(IcmpError::Truncated)?;
        if checksum::checksum(b) != 0 {
            return Err(IcmpError::Checksum);
        }
        let (ty, code) = (hdr[0], hdr[1]);
        let ident = be16(b, 4).ok_or(IcmpError::Truncated)?;
        let seq = be16(b, 6).ok_or(IcmpError::Truncated)?;
        let rest = be32(b, 4).ok_or(IcmpError::Truncated)?;
        let data = &b[HEADER_LEN..];
        Ok(match ty {
            ECHO_REQUEST => Message::EchoRequest { ident, seq, data },
            ECHO_REPLY => Message::EchoReply { ident, seq, data },
            DEST_UNREACHABLE | TIME_EXCEEDED => Message::Error {
                ty,
                code,
                rest,
                original: data,
            },
            _ => Message::Other { ty, code },
        })
    }
}

/// Writes an echo request or reply: 8 bytes of header, then `data`.
/// `out` must be exactly `HEADER_LEN + data.len()` long.
pub fn write_echo(out: &mut [u8], ty: u8, ident: u16, seq: u16, data: &[u8]) {
    out[0] = ty;
    out[1] = 0;
    put16(out, 2, 0);
    put16(out, 4, ident);
    put16(out, 6, seq);
    out[HEADER_LEN..].copy_from_slice(data);
    let c = checksum::checksum(out);
    put16(out, 2, c);
}

/// Turns a copy of an echo request into its reply: the type byte goes
/// from 8 to 0 and the checksum is patched for that one word (RFC 1624)
/// instead of summing the whole message again.
pub fn request_to_reply(msg: &mut [u8]) {
    let old = u16::from_be_bytes([msg[0], msg[1]]);
    msg[0] = ECHO_REPLY;
    let new = u16::from_be_bytes([msg[0], msg[1]]);
    let hc = u16::from_be_bytes([msg[2], msg[3]]);
    let mut c = checksum::update(hc, old, new);
    // A reply whose other words are all zero (identifier, sequence and
    // data zero) sums to +0, so its checksum is 0xffff; Eqn. 3 gives
    // 0x0000 there, which the receiver's sum rejects. Chapter 17's fuzzer
    // found it.
    if c == 0 && msg[..2] == [0, 0] && msg[4..].iter().all(|&b| b == 0) {
        c = 0xffff;
    }
    put16(msg, 2, c);
}

/// How many bytes of the offending packet an error quotes: as much as
/// fits in `MAX_ERROR_PACKET` with our 20-byte IP header and the 8-byte
/// ICMP header (RFC 1122 3.2.2: at least the header and 8 data bytes).
pub fn quote_len(original_len: usize) -> usize {
    original_len.min(MAX_ERROR_PACKET - 20 - HEADER_LEN)
}

/// Writes an error message quoting `original`; `out` must be exactly
/// `HEADER_LEN + original.len()` long.
pub fn write_error(
    out: &mut [u8],
    ty: u8,
    code: u8,
    rest: u32,
    original: &[u8],
) {
    out[0] = ty;
    out[1] = code;
    put16(out, 2, 0);
    put32(out, 4, rest);
    out[HEADER_LEN..].copy_from_slice(original);
    let c = checksum::checksum(out);
    put16(out, 2, c);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_round_trip_and_reply() {
        let data = [0x10, 0x11, 0x12, 0x13, 0x14];
        let mut b = vec![0u8; HEADER_LEN + data.len()];
        write_echo(&mut b, ECHO_REQUEST, 0x1234, 7, &data);
        let m = Message::parse(&b).unwrap();
        assert_eq!(
            m,
            Message::EchoRequest {
                ident: 0x1234,
                seq: 7,
                data: &data
            }
        );
        request_to_reply(&mut b);
        let mut want = vec![0u8; b.len()];
        write_echo(&mut want, ECHO_REPLY, 0x1234, 7, &data);
        assert_eq!(b, want, "incremental update == full checksum");
    }

    #[test]
    fn all_zero_reply_gets_0xffff() {
        // An echo request with identifier 0, sequence 0 and zero data:
        // the reply is all zero words, and its checksum is 0xffff.
        let mut b = vec![0u8; HEADER_LEN + 59];
        write_echo(&mut b, ECHO_REQUEST, 0, 0, &[0; 59]);
        assert_eq!(&b[2..4], &[0xf7, 0xff]);
        request_to_reply(&mut b);
        assert_eq!(&b[2..4], &[0xff, 0xff]);
        assert!(matches!(Message::parse(&b), Ok(Message::EchoReply { .. })));
    }

    #[test]
    fn errors_and_bad_input() {
        let quoted = [0x45u8; 28];
        let mut b = vec![0u8; HEADER_LEN + quoted.len()];
        write_error(&mut b, DEST_UNREACHABLE, PORT_UNREACHABLE, 0, &quoted);
        match Message::parse(&b).unwrap() {
            Message::Error {
                ty, code, original, ..
            } => {
                assert_eq!((ty, code, original.len()), (3, 3, 28));
            }
            m => panic!("{m:?}"),
        }
        b[9] ^= 1;
        assert_eq!(Message::parse(&b), Err(IcmpError::Checksum));
        assert_eq!(Message::parse(&b[..7]), Err(IcmpError::Truncated));
        assert_eq!(quote_len(3000), 548);
    }
}
