//! One target per parser, on raw bytes. Besides "never panics", each
//! checks what a successful parse promises: lengths that add up, and for
//! the parsers that have a writer or an incremental update, that the
//! result checks out again.

use rnet::arp::ArpPacket;
use rnet::checksum;
use rnet::eth::Frame;
use rnet::icmp::{self, Message};
use rnet::ipv4::{self, Ipv4Header};
use rnet::tcp::segment::{self, Header};
use rnet::trace::{self, Detail};
use rnet::udp::UdpHeader;
use std::net::Ipv4Addr;

/// The addresses the transport targets check their pseudo-header with:
/// the lab's kernel to rnet.
pub const SRC: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
pub const DST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

pub fn eth(b: &[u8]) {
    if let Ok(f) = Frame::parse(b) {
        assert!(f.payload.len() + 14 == b.len(), "eth payload length");
        assert!(f.ethertype >= 0x0600, "eth accepted an 802.3 length");
    }
}

pub fn arp(b: &[u8]) {
    if let Ok(p) = ArpPacket::parse(b) {
        let mut out = [0u8; rnet::arp::PACKET_LEN];
        p.write(&mut out);
        assert!(ArpPacket::parse(&out) == Ok(p), "ARP write/parse differ");
        assert!(out[..] == b[..out.len()], "ARP bytes differ after write");
    }
}

pub fn ipv4(b: &[u8]) {
    let Ok((h, payload)) = Ipv4Header::parse(b) else {
        return;
    };
    let hl = h.header_len;
    assert!((20..=60).contains(&hl), "IHL {hl}");
    let want = usize::from(h.total_len) - hl;
    assert!(
        payload.len() == want,
        "IP payload {} != {want}",
        payload.len()
    );
    assert!(h.payload_len() == want, "payload_len()");
    // RFC 1624: the incremental update after a TTL decrement must give
    // the checksum a full recomputation gives.
    let mut copy = b.to_vec();
    if ipv4::decrement_ttl(&mut copy).is_some() {
        let ok = checksum::checksum(&copy[..hl]) == 0;
        assert!(ok, "RFC 1624 update gave a wrong checksum");
    }
}

pub fn icmp(b: &[u8]) {
    let Ok(m) = Message::parse(b) else {
        return;
    };
    assert!(checksum::checksum(b) == 0, "ICMP accepted a bad checksum");
    if let Message::EchoRequest { ident, seq, data } = m {
        let mut copy = b.to_vec();
        icmp::request_to_reply(&mut copy);
        let r = Message::parse(&copy);
        let want = Message::EchoReply { ident, seq, data };
        assert!(r == Ok(want), "echo reply from a request: {r:?}");
    }
}

pub fn udp(b: &[u8]) {
    if let Ok((h, data)) = UdpHeader::parse(b, SRC, DST) {
        let len = usize::from(h.len);
        assert!(len >= 8 && len <= b.len(), "UDP length {len}");
        assert!(data.len() + 8 == len, "UDP data length");
    }
}

pub fn tcp(b: &[u8]) {
    let o = segment::parse_options(b);
    assert!(o.sack_blocks().len() <= 4, "more than 4 SACK blocks");
    let checked = Header::parse_checked(b, SRC, DST);
    let Ok((h, data)) = Header::parse(b) else {
        assert!(
            checked.is_err(),
            "parse_checked accepted what parse refused"
        );
        return;
    };
    let hl = h.header_len;
    assert!((20..=60).contains(&hl), "data offset {hl}");
    assert!(data.len() + hl == b.len(), "TCP data length");
    // Written back in Linux's layout, the options must still fit the 40
    // bytes the data offset can describe, and parse to themselves.
    let n = h.options.wire_len();
    assert!(n <= 40, "options that parsed take {n} bytes in our layout");
    let mut out = vec![0u8; segment::segment_len(&h.options, data.len())];
    segment::write(&mut out, &h, SRC, DST, data);
    let back = Header::parse_checked(&out, SRC, DST);
    let (p, d) = back.unwrap_or_else(|e| panic!("TCP write: {e:?}"));
    // Compared field by field: slots past `sack_len` are not part of the
    // value (a second SACK option leaves the first one's extra blocks
    // there; the last SACK option wins, as in Linux), and blocks that do
    // not fit beside the other options are left out (`sack_fit`).
    let (a, b) = (&p.options, &h.options);
    let same = a.mss == b.mss
        && a.window_scale == b.window_scale
        && a.sack_permitted == b.sack_permitted
        && a.timestamps == b.timestamps
        && a.sack_blocks() == &b.sack_blocks()[..b.sack_fit()];
    assert!(same, "TCP options round trip");
    assert!(d == data, "TCP data round trip");
}

pub fn trace(b: &[u8]) {
    for (link, verbose) in [(false, false), (true, true)] {
        let s = trace::describe(b, Detail { link, verbose });
        assert!(!s.is_empty(), "empty trace line");
    }
}
