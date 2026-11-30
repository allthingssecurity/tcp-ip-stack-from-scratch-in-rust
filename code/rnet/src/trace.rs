//! One line per frame, in tcpdump's words, so that rnet's own trace and a
//! capture on tap0 can be read side by side. `describe` works on raw
//! bytes and never panics, so it doubles as rdump's decoder.

use crate::arp::{ArpPacket, OP_REPLY, OP_REQUEST};
use crate::checksum;
use crate::eth::{self, Frame};
use crate::icmp::{self, Message};
use crate::ipv4::{self, Ipv4Header, PROTO_TCP};
use crate::tcp::segment::{self as seg, Header as TcpHeader};
use crate::time::Instant;
use crate::wire::{be16, be32};
use std::fmt::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    In,
    Out,
    /// Not a frame: something the stack did, such as a TCP state change.
    Event,
}

#[derive(Debug, Clone)]
pub struct TraceLine {
    pub at: Instant,
    pub dir: Dir,
    pub text: String,
}

impl fmt::Display for Dir {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Dir::In => "In ",
            Dir::Out => "Out",
            Dir::Event => "---",
        })
    }
}

/// How much to print: `link` adds the Ethernet header (`tcpdump -e`),
/// `verbose` the IP header fields (`tcpdump -v`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Detail {
    pub link: bool,
    pub verbose: bool,
}

/// Describes one Ethernet frame.
pub fn describe(frame: &[u8], d: Detail) -> String {
    let mut s = String::new();
    let f = match Frame::parse(frame) {
        Ok(f) => f,
        Err(e) => return format!("bad frame ({e:?}), length {}", frame.len()),
    };
    if d.link {
        let name = match f.ethertype {
            eth::ETHERTYPE_IPV4 => "IPv4",
            eth::ETHERTYPE_ARP => "ARP",
            eth::ETHERTYPE_IPV6 => "IPv6",
            _ => "Unknown",
        };
        let _ = write!(
            s,
            "{} > {}, ethertype {name} ({:#06x}), length {}: ",
            f.src,
            f.dst,
            f.ethertype,
            frame.len()
        );
    }
    match f.ethertype {
        eth::ETHERTYPE_ARP => arp(&mut s, f.payload, d),
        eth::ETHERTYPE_IPV4 => ip(&mut s, f.payload, d),
        t => {
            let _ = write!(s, "ethertype {t:#06x}, length {}", frame.len());
        }
    }
    s
}

fn arp(s: &mut String, b: &[u8], d: Detail) {
    if !d.link {
        s.push_str("ARP, ");
    }
    // tcpdump's "length" is everything after the Ethernet header, so a
    // frame padded to 60 bytes shows 46, not 28.
    let len = b.len();
    let _ = match ArpPacket::parse(b) {
        Ok(p) if p.op == OP_REQUEST => {
            let _ = write!(s, "Request who-has {}", p.target_ip);
            // A request may name the MAC it expects (arping does).
            if p.target_mac != crate::eth::MacAddr::ZERO {
                let _ = write!(s, " ({})", p.target_mac);
            }
            write!(s, " tell {}, length {len}", p.sender_ip)
        }
        Ok(p) if p.op == OP_REPLY => write!(
            s,
            "Reply {} is-at {}, length {len}",
            p.sender_ip, p.sender_mac
        ),
        Ok(p) => write!(s, "op {}, length {len}", p.op),
        Err(e) => write!(s, "bad ({e:?}), length {len}"),
    };
}

fn proto_name(p: u8) -> String {
    match p {
        ipv4::PROTO_ICMP => "ICMP (1)".into(),
        ipv4::PROTO_TCP => "TCP (6)".into(),
        ipv4::PROTO_UDP => "UDP (17)".into(),
        p => format!("unknown ({p})"),
    }
}

fn ip(s: &mut String, b: &[u8], d: Detail) {
    if !d.link {
        s.push_str("IP ");
    }
    let (h, payload) = match Ipv4Header::parse(b) {
        Ok(x) => x,
        Err(e) => {
            let _ = write!(s, "bad header ({e:?}), length {}", b.len());
            return;
        }
    };
    if d.verbose {
        let mut flags = Vec::new();
        if h.more_fragments {
            flags.push("+");
        }
        if h.dont_fragment {
            flags.push("DF");
        }
        let _ = write!(
            s,
            "(tos {:#x}, ttl {}, id {}, offset {}, flags [{}], proto {}, \
             length {}) ",
            h.tos,
            h.ttl,
            h.id,
            h.frag_offset,
            if flags.is_empty() {
                "none".into()
            } else {
                flags.join(",")
            },
            proto_name(h.proto),
            h.total_len
        );
    }
    if h.frag_offset != 0 {
        // tcpdump, too, can only name the protocol of a later fragment.
        let _ = write!(s, "{} > {}: ip-proto-{}", h.src, h.dst, h.proto);
        return;
    }
    match h.proto {
        ipv4::PROTO_ICMP => {
            let _ = write!(s, "{} > {}: ", h.src, h.dst);
            icmp_text(s, payload, h.is_fragment());
        }
        ipv4::PROTO_UDP => {
            let (sp, dp) = (be16(payload, 0), be16(payload, 2));
            let len = be16(payload, 4);
            match (sp, dp, len) {
                (Some(sp), Some(dp), Some(len)) => {
                    let _ = write!(
                        s,
                        "{}.{sp} > {}.{dp}: UDP, length {}",
                        h.src,
                        h.dst,
                        len.saturating_sub(8)
                    );
                }
                _ => {
                    let _ = write!(s, "{} > {}: UDP, truncated", h.src, h.dst);
                }
            }
        }
        ipv4::PROTO_TCP => tcp_text(s, &h, payload, d.verbose),
        p => {
            let _ =
                write!(s, "{} > {}: ip-proto-{p} {}", h.src, h.dst, b.len());
        }
    }
}

fn icmp_text(s: &mut String, b: &[u8], fragment: bool) {
    let len = b.len();
    // The first fragment of a big ping has no complete message to check
    // the checksum of; decode the header fields alone.
    let msg = if fragment {
        match (b.first(), be16(b, 4), be16(b, 6)) {
            (Some(&ty), Some(ident), Some(seq)) => match ty {
                icmp::ECHO_REQUEST => Ok(Message::EchoRequest {
                    ident,
                    seq,
                    data: &[],
                }),
                icmp::ECHO_REPLY => Ok(Message::EchoReply {
                    ident,
                    seq,
                    data: &[],
                }),
                ty => Ok(Message::Other { ty, code: 0 }),
            },
            _ => Err(icmp::IcmpError::Truncated),
        }
    } else {
        Message::parse(b)
    };
    let _ = match msg {
        Ok(Message::EchoRequest { ident, seq, .. }) => {
            write!(s, "ICMP echo request, id {ident}, seq {seq}, length {len}")
        }
        Ok(Message::EchoReply { ident, seq, .. }) => {
            write!(s, "ICMP echo reply, id {ident}, seq {seq}, length {len}")
        }
        Ok(Message::Error {
            ty, code, original, ..
        }) => {
            s.push_str("ICMP ");
            error_text(s, ty, code, original);
            write!(s, ", length {len}")
        }
        Ok(Message::Other { ty, code }) => {
            write!(s, "ICMP type {ty}, code {code}, length {len}")
        }
        Err(e) => write!(s, "ICMP bad ({e:?}), length {len}"),
    };
}

fn error_text(s: &mut String, ty: u8, code: u8, original: &[u8]) {
    // The quoted header: enough of it to name what was refused.
    let dst = original
        .get(16..20)
        .map(|a| std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3]));
    let proto = original.get(9).copied();
    let ihl = original.first().map(|b| usize::from(b & 0x0f) * 4);
    let dport = ihl.and_then(|l| be16(original, l + 2));
    let _ = match (ty, code, dst) {
        (icmp::TIME_EXCEEDED, icmp::REASSEMBLY_EXCEEDED, _) => {
            write!(s, "ip reassembly time exceeded")
        }
        (icmp::TIME_EXCEEDED, _, _) => write!(s, "time exceeded in-transit"),
        (_, icmp::PORT_UNREACHABLE, Some(d)) => {
            let p = if proto == Some(ipv4::PROTO_TCP) {
                "tcp"
            } else {
                "udp"
            };
            write!(s, "{d} {p} port {} unreachable", dport.unwrap_or(0))
        }
        (_, icmp::PROTOCOL_UNREACHABLE, Some(d)) => {
            write!(s, "{d} protocol {} unreachable", proto.unwrap_or(0))
        }
        (_, icmp::HOST_UNREACHABLE, Some(d)) => {
            write!(s, "host {d} unreachable")
        }
        (_, icmp::NET_UNREACHABLE, Some(d)) => write!(s, "net {d} unreachable"),
        _ => write!(s, "type {ty}, code {code}"),
    };
}

/// TCP, the way `tcpdump -S` prints it (absolute sequence numbers):
/// flags in tcpdump's order, `seq` only when the segment occupies sequence
/// space, then ack, window, options and the data length. With `verbose`,
/// the checksum, checked against the pseudo-header, as `tcpdump -v` does.
fn tcp_text(s: &mut String, h: &Ipv4Header, b: &[u8], verbose: bool) {
    let t = match TcpHeader::parse(b) {
        Ok((t, _)) => t,
        Err(_) => {
            let ports = (be16(b, 0), be16(b, 2));
            let _ = match ports {
                (Some(sp), Some(dp)) => write!(
                    s,
                    "{}.{sp} > {}.{dp}: Flags [bad hdr length], length {}",
                    h.src,
                    h.dst,
                    b.len()
                ),
                _ => write!(s, "{} > {}: tcp truncated", h.src, h.dst),
            };
            return;
        }
    };
    let mut f = String::new();
    let names = [
        (seg::FIN, 'F'),
        (seg::SYN, 'S'),
        (seg::RST, 'R'),
        (seg::PSH, 'P'),
        (seg::ACK, '.'),
        (seg::URG, 'U'),
        (seg::ECE, 'E'),
        (seg::CWR, 'W'),
    ];
    for (bit, c) in names {
        if t.flags & bit != 0 {
            f.push(c);
        }
    }
    let len = b.len().saturating_sub(t.header_len);
    let _ = write!(
        s,
        "{}.{} > {}.{}: Flags [{f}]",
        h.src, t.src_port, h.dst, t.dst_port
    );
    if verbose {
        let sum =
            checksum::pseudo_header(h.src, h.dst, PROTO_TCP, b.len() as u16);
        let ok = checksum::finish(checksum::add(sum, b)) == 0;
        let word = if ok { "correct" } else { "incorrect" };
        let _ = write!(s, ", cksum {:#06x} ({word})", t.checksum);
    }
    if len > 0 || t.flags & (seg::SYN | seg::FIN | seg::RST) != 0 {
        let _ = write!(s, ", seq {}", t.seq);
        if len > 0 {
            let _ = write!(s, ":{}", t.seq + len as u32);
        }
    }
    if t.flags & seg::ACK != 0 {
        let _ = write!(s, ", ack {}", t.ack);
    }
    let _ = write!(s, ", win {}", t.window);
    if t.flags & seg::URG != 0 {
        let _ = write!(s, ", urg {}", t.urgent);
    }
    let opts =
        options_text(b.get(seg::HEADER_LEN..t.header_len).unwrap_or(&[]));
    if !opts.is_empty() {
        let _ = write!(s, ", options [{opts}]");
    }
    let _ = write!(s, ", length {len}");
}

/// The options area in tcpdump's words: `mss 1460,sackOK,TS val 1 ecr
/// 0,nop,wscale 7`. Walks the raw bytes (not the parsed `Options`) so
/// that NOPs, unknown kinds and malformed lengths show as they are.
fn options_text(mut b: &[u8]) -> String {
    let mut out: Vec<String> = Vec::new();
    while let Some(&kind) = b.first() {
        match kind {
            0 => {
                out.push("eol".into());
                break;
            }
            1 => {
                out.push("nop".into());
                b = &b[1..];
                continue;
            }
            _ => {}
        }
        let len = b.get(1).map_or(0, |&l| usize::from(l));
        if len < 2 || len > b.len() {
            out.push(format!("opt-{kind} [bad length {len}]"));
            break;
        }
        let body = &b[2..len];
        out.push(match (kind, body.len()) {
            (2, 2) => format!("mss {}", be16(body, 0).unwrap_or(0)),
            (3, 1) => format!("wscale {}", body[0]),
            (4, 0) => "sackOK".into(),
            (5, n) if n % 8 == 0 => {
                let mut t = format!("sack {} ", n / 8);
                for blk in body.chunks_exact(8) {
                    let l = be32(blk, 0).unwrap_or(0);
                    let r = be32(blk, 4).unwrap_or(0);
                    let _ = write!(t, "{{{l}:{r}}}");
                }
                t
            }
            (8, 8) => format!(
                "TS val {} ecr {}",
                be32(body, 0).unwrap_or(0),
                be32(body, 4).unwrap_or(0)
            ),
            (k, _) => format!("unknown-{k}"),
        });
        b = &b[len..];
    }
    out.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arp::ArpPacket;
    use crate::eth::MacAddr;
    use std::net::Ipv4Addr;

    #[test]
    fn arp_request_like_tcpdump() {
        let mut f = vec![0u8; 42];
        eth::write_header(
            &mut f,
            MacAddr::BROADCAST,
            MacAddr([2, 0, 0, 0, 0, 1]),
            eth::ETHERTYPE_ARP,
        );
        ArpPacket {
            op: OP_REQUEST,
            sender_mac: MacAddr([2, 0, 0, 0, 0, 1]),
            sender_ip: Ipv4Addr::new(10, 0, 0, 1),
            target_mac: MacAddr::ZERO,
            target_ip: Ipv4Addr::new(10, 0, 0, 2),
        }
        .write(&mut f[14..]);
        assert_eq!(
            describe(&f, Detail::default()),
            "ARP, Request who-has 10.0.0.2 tell 10.0.0.1, length 28"
        );
        let link = Detail {
            link: true,
            verbose: false,
        };
        assert_eq!(
            describe(&f, link),
            "02:00:00:00:00:01 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), \
             length 42: Request who-has 10.0.0.2 tell 10.0.0.1, length 28"
        );
    }

    #[test]
    fn garbage_never_panics() {
        let mut seed = crate::rng::Rng::new(1);
        for n in 0..2000 {
            let len = n % 120;
            let mut f: Vec<u8> =
                (0..len).map(|_| seed.next_u64() as u8).collect();
            if len > 14 {
                f[12] = 0x08;
                f[13] = [0x00, 0x06][n % 2];
            }
            if len > 15 && n % 2 == 0 {
                f[14] = 0x45;
            }
            for d in [false, true] {
                describe(
                    &f,
                    Detail {
                        link: d,
                        verbose: d,
                    },
                );
            }
        }
    }
}
