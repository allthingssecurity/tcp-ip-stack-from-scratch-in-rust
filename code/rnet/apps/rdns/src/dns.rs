//! Just enough DNS (RFC 1035) to ask one question and read the answer.
//! The answer comes from the network, so the parser returns `None` on
//! anything it does not like and never indexes past the end.

use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

pub fn type_from_name(s: &str) -> Option<u16> {
    Some(match s.to_ascii_uppercase().as_str() {
        "A" => TYPE_A,
        "NS" => TYPE_NS,
        "CNAME" => TYPE_CNAME,
        "PTR" => TYPE_PTR,
        "MX" => TYPE_MX,
        "TXT" => TYPE_TXT,
        "AAAA" => TYPE_AAAA,
        _ => return None,
    })
}

pub fn type_name(t: u16) -> String {
    match t {
        TYPE_A => "A".into(),
        TYPE_NS => "NS".into(),
        TYPE_CNAME => "CNAME".into(),
        TYPE_PTR => "PTR".into(),
        TYPE_MX => "MX".into(),
        TYPE_TXT => "TXT".into(),
        TYPE_AAAA => "AAAA".into(),
        t => format!("TYPE{t}"),
    }
}

/// A query: 12-byte header (ID, flags with RD set, one question), then
/// the name as length-prefixed labels, the type and class IN (RFC 1035
/// 4.1.1, 4.1.2). `None` if a label is empty or over 63 bytes.
pub fn query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(12 + name.len() + 6);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD: recursion desired
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // 1 question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    if q.len() - 12 > 255 {
        return None;
    }
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(q)
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Reads a name at `at`, following compression pointers (RFC 1035
/// 4.1.4). Returns the name and the offset just after it in the record.
fn name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    // A pointer loop would never end: allow as many jumps as a message
    // could legitimately need, and no more.
    for _ in 0..128 {
        let len = *msg.get(at)?;
        match len >> 6 {
            0b00 if len == 0 => {
                if out.is_empty() {
                    out.push('.');
                }
                return Some((out, end.unwrap_or(at + 1)));
            }
            0b00 => {
                let label = msg.get(at + 1..at + 1 + usize::from(len))?;
                for &c in label {
                    if c.is_ascii_graphic() && c != b'.' && c != b'\\' {
                        out.push(c as char);
                    } else {
                        let _ = write!(out, "\\{c:03}");
                    }
                }
                out.push('.');
                if out.len() > 1024 {
                    return None;
                }
                at += 1 + usize::from(len);
            }
            0b11 => {
                let ptr = usize::from(be16(msg, at)? & 0x3fff);
                end.get_or_insert(at + 2);
                at = ptr;
            }
            _ => return None, // 01 and 10 are reserved
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    /// The data, in the presentation form dig prints.
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub id: u16,
    pub rcode: u8,
    pub truncated: bool,
    pub answers: Vec<Record>,
}

pub fn rcode_name(r: u8) -> &'static str {
    match r {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "RCODE?",
    }
}

fn rdata(msg: &[u8], rtype: u16, at: usize, len: usize) -> Option<String> {
    let d = msg.get(at..at + len)?;
    Some(match (rtype, len) {
        (TYPE_A, 4) => Ipv4Addr::new(d[0], d[1], d[2], d[3]).to_string(),
        (TYPE_AAAA, 16) => {
            let b: [u8; 16] = d.try_into().ok()?;
            Ipv6Addr::from(b).to_string()
        }
        (TYPE_CNAME | TYPE_NS | TYPE_PTR, _) => name(msg, at)?.0,
        (TYPE_MX, _) => {
            format!("{} {}", be16(msg, at)?, name(msg, at + 2)?.0)
        }
        (TYPE_TXT, _) => {
            let mut s = String::new();
            let mut i = 0;
            while i < d.len() {
                let n = usize::from(d[i]);
                let t = d.get(i + 1..i + 1 + n)?;
                if !s.is_empty() {
                    s.push(' ');
                }
                let _ = write!(s, "\"{}\"", String::from_utf8_lossy(t));
                i += 1 + n;
            }
            s
        }
        _ => {
            let mut s = format!("\\# {len} ");
            for b in d {
                let _ = write!(s, "{b:02x}");
            }
            s
        }
    })
}

/// Parses a response: header, the questions (skipped), the answers.
pub fn parse(msg: &[u8]) -> Option<Response> {
    let id = be16(msg, 0)?;
    let flags = be16(msg, 2)?;
    if flags & 0x8000 == 0 {
        return None; // QR clear: a query, not a response
    }
    let qd = be16(msg, 4)?;
    let an = be16(msg, 6)?;
    let mut at = 12;
    for _ in 0..qd {
        at = name(msg, at)?.1 + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (owner, next) = name(msg, at)?;
        let rtype = be16(msg, next)?;
        let ttl = be32(msg, next + 4)?;
        let len = usize::from(be16(msg, next + 8)?);
        let data = rdata(msg, rtype, next + 10, len)?;
        answers.push(Record {
            name: owner,
            rtype,
            ttl,
            data,
        });
        at = next + 10 + len;
    }
    Some(Response {
        id,
        rcode: (flags & 0x000f) as u8,
        truncated: flags & 0x0200 != 0,
        answers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A response for example.com A built by hand: one answer whose owner
    // name is a pointer to the question (offset 12).
    fn response() -> Vec<u8> {
        let mut r = query(0xbeef, "example.com", TYPE_A).unwrap();
        r[2] = 0x81; // QR, RD
        r[3] = 0x80; // RA
        r[7] = 1; // one answer
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4]);
        r.extend_from_slice(&[93, 184, 215, 14]);
        r
    }

    #[test]
    fn query_layout() {
        let q = query(0x1234, "example.com.", TYPE_A).unwrap();
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&q[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
        assert!(query(1, "a..b", TYPE_A).is_none());
        assert!(query(1, &"x".repeat(64), TYPE_A).is_none());
    }

    #[test]
    fn parse_with_pointer() {
        let r = parse(&response()).unwrap();
        assert_eq!((r.id, r.rcode, r.truncated), (0xbeef, 0, false));
        assert_eq!(
            r.answers,
            [Record {
                name: "example.com.".into(),
                rtype: TYPE_A,
                ttl: 3600,
                data: "93.184.215.14".into(),
            }]
        );
    }

    #[test]
    fn hostile_answers() {
        // A pointer to itself loops forever unless the jumps are capped.
        let mut r = response();
        let n = r.len();
        r[n - 16] = 0xc0;
        r[n - 15] = (n - 16) as u8;
        assert!(parse(&r).is_none());
        // Every truncation fails cleanly.
        let r = response();
        for n in 0..r.len() {
            assert!(parse(&r[..n]).is_none(), "len {n}");
        }
        let mut x = 0x9e3779b9u32;
        for _ in 0..2000 {
            let mut m = response();
            for b in m.iter_mut().skip(12) {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                if x.is_multiple_of(7) {
                    *b = x as u8;
                }
            }
            let _ = parse(&m);
        }
    }
}
