//! Fragments. A datagram bigger than the link's MTU travels as several IP
//! packets with the same (source, destination, protocol, ID); each says
//! where its bytes go and whether more follow (RFC 791 2.3, 3.2). We
//! reassemble the plain case and refuse the rest: overlapping pieces,
//! datagrams over a size limit, and more partial datagrams than a few.

use super::Ipv4Header;
use crate::time::{Duration, Instant};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    id: u16,
}

#[derive(Debug)]
struct Partial {
    key: Key,
    data: Vec<u8>,
    /// Byte ranges received so far, sorted and merged.
    have: Vec<(usize, usize)>,
    /// Known once the last fragment (MF clear) has arrived.
    total: Option<usize>,
    deadline: Instant,
    /// The first fragment's IP header and 8 bytes of data: what an ICMP
    /// Time Exceeded must quote if we give up (RFC 792).
    first: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragDrop {
    /// Already reassembling the maximum number of datagrams.
    TooMany,
    /// The datagram would be bigger than our limit.
    TooBig,
    /// A fragment overlaps bytes we already have (not an exact copy).
    Overlap,
    /// A fragment other than the last whose length is not a multiple of 8,
    /// or an empty one.
    BadLength,
    /// The fragments disagree about where the datagram ends.
    Inconsistent,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FragResult {
    /// Kept; more fragments are needed.
    Incomplete,
    /// An exact copy of a fragment we have; ignored.
    Duplicate,
    /// The whole payload, in order.
    Complete(Vec<u8>),
    /// Refused; the partial datagram (if any) was thrown away.
    Dropped(FragDrop),
}

#[derive(Debug)]
pub struct Reassembler {
    partials: Vec<Partial>,
    max: usize,
    max_len: usize,
    timeout: Duration,
}

impl Reassembler {
    pub fn new(cfg: &crate::config::Ipv4Config) -> Reassembler {
        Reassembler {
            partials: Vec::new(),
            max: cfg.max_reassemblies,
            // Total Length is 16 bits: no datagram is bigger than this.
            max_len: cfg.max_reassembled.min(65535 - super::HEADER_LEN),
            timeout: cfg.reassembly_timeout,
        }
    }

    /// Adds one fragment. `packet` is the whole IP packet (header
    /// included), `payload` its data.
    pub fn insert(
        &mut self,
        now: Instant,
        h: &Ipv4Header,
        packet: &[u8],
        payload: &[u8],
    ) -> FragResult {
        let key = Key {
            src: h.src,
            dst: h.dst,
            proto: h.proto,
            id: h.id,
        };
        let (start, len) = (h.frag_offset, payload.len());
        let end = start + len;
        let i = match self.partials.iter().position(|p| p.key == key) {
            Some(i) => i,
            None => {
                if self.partials.len() >= self.max {
                    return FragResult::Dropped(FragDrop::TooMany);
                }
                self.partials.push(Partial {
                    key,
                    data: Vec::new(),
                    have: Vec::new(),
                    total: None,
                    deadline: now + self.timeout,
                    first: None,
                });
                self.partials.len() - 1
            }
        };
        let p = &mut self.partials[i];
        let verdict = if len == 0 || (h.more_fragments && len % 8 != 0) {
            Err(FragDrop::BadLength)
        } else if end > self.max_len {
            Err(FragDrop::TooBig)
        } else if p.have.contains(&(start, end)) {
            return FragResult::Duplicate;
        } else if p.have.iter().any(|&(s, e)| start < e && s < end) {
            // Linux, too, drops the whole datagram when pieces overlap
            // (net/ipv4/inet_fragment.c, inet_frag_queue_insert).
            Err(FragDrop::Overlap)
        } else {
            let last_seen = p.have.last().map_or(0, |&(_, e)| e);
            match (h.more_fragments, p.total) {
                (false, Some(t)) if t != end => Err(FragDrop::Inconsistent),
                (false, _) if last_seen > end => Err(FragDrop::Inconsistent),
                (true, Some(t)) if end > t => Err(FragDrop::Inconsistent),
                _ => Ok(()),
            }
        };
        if let Err(why) = verdict {
            self.partials.swap_remove(i);
            return FragResult::Dropped(why);
        }
        if !h.more_fragments {
            p.total = Some(end);
        }
        if start == 0 {
            let n = packet.len().min(h.header_len + 8);
            p.first = Some(packet[..n].to_vec());
        }
        if p.data.len() < end {
            p.data.resize(end, 0);
        }
        p.data[start..end].copy_from_slice(payload);
        p.have.push((start, end));
        p.have.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(p.have.len());
        for &(s, e) in &p.have {
            match merged.last_mut() {
                Some(last) if last.1 == s => last.1 = e,
                _ => merged.push((s, e)),
            }
        }
        p.have = merged;
        match p.total {
            Some(t) if p.have == [(0, t)] => {
                let done = self.partials.swap_remove(i);
                FragResult::Complete(done.data)
            }
            _ => FragResult::Incomplete,
        }
    }

    /// Throws away datagrams whose time is up. Returns, for each, the
    /// first fragment's header and 8 bytes when we had it.
    pub fn expire(&mut self, now: Instant) -> Vec<Option<Vec<u8>>> {
        let mut gone = Vec::new();
        self.partials.retain_mut(|p| {
            if p.deadline > now {
                return true;
            }
            gone.push(p.first.take());
            false
        });
        gone
    }

    pub fn poll_at(&self) -> Option<Instant> {
        self.partials.iter().map(|p| p.deadline).min()
    }

    pub fn in_progress(&self) -> usize {
        self.partials.len()
    }
}

/// Splits `len` bytes of payload into fragments for a link of `mtu`:
/// (offset, length, more fragments follow). Every piece but the last is a
/// multiple of 8 bytes, because the offset field counts 8-byte units.
pub fn split(len: usize, mtu: usize) -> Vec<(usize, usize, bool)> {
    let chunk = (mtu.saturating_sub(super::HEADER_LEN) / 8 * 8).max(8);
    let mut out = Vec::new();
    let mut off = 0;
    while off < len {
        let n = chunk.min(len - off);
        out.push((off, n, off + n < len));
        off += n;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::ipv4::PROTO_ICMP;

    fn frag(off: usize, len: usize, more: bool) -> (Ipv4Header, Vec<u8>) {
        let mut h = Ipv4Header::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            PROTO_ICMP,
            64,
            len,
        );
        h.id = 77;
        h.frag_offset = off;
        h.more_fragments = more;
        let data = (off..off + len).map(|i| i as u8).collect();
        (h, data)
    }

    fn put(
        r: &mut Reassembler,
        off: usize,
        len: usize,
        more: bool,
    ) -> FragResult {
        let (h, d) = frag(off, len, more);
        r.insert(Instant::ZERO, &h, &d, &d)
    }

    #[test]
    fn any_order_reassembles() {
        let mut r = Reassembler::new(&Config::default().ipv4);
        assert_eq!(put(&mut r, 2960, 48, false), FragResult::Incomplete);
        assert_eq!(put(&mut r, 0, 1480, true), FragResult::Incomplete);
        assert_eq!(put(&mut r, 0, 1480, true), FragResult::Duplicate);
        let FragResult::Complete(d) = put(&mut r, 1480, 1480, true) else {
            panic!("not complete");
        };
        assert_eq!(d.len(), 3008);
        assert!(d.iter().enumerate().all(|(i, &b)| b == i as u8));
        assert_eq!(r.in_progress(), 0);
    }

    #[test]
    fn refusals() {
        let cfg = Config::default().ipv4;
        let mut r = Reassembler::new(&cfg);
        put(&mut r, 0, 1480, true);
        let o = put(&mut r, 1472, 16, true);
        assert_eq!(o, FragResult::Dropped(FragDrop::Overlap));
        assert_eq!(r.in_progress(), 0, "whole datagram dropped");
        let o = put(&mut r, 0, 100, true);
        assert_eq!(o, FragResult::Dropped(FragDrop::BadLength));
        let o = put(&mut r, cfg.max_reassembled, 8, false);
        assert_eq!(o, FragResult::Dropped(FragDrop::TooBig));
        put(&mut r, 0, 8, true);
        put(&mut r, 64, 8, false);
        let o = put(&mut r, 80, 8, false);
        assert_eq!(o, FragResult::Dropped(FragDrop::Inconsistent));
    }

    #[test]
    fn limit_and_timeout() {
        let cfg = Config::default().ipv4;
        let mut r = Reassembler::new(&cfg);
        for id in 0..cfg.max_reassemblies as u16 + 1 {
            let (mut h, d) = frag(0, 8, true);
            h.id = id;
            let o = r.insert(Instant::ZERO, &h, &d, &d);
            let want = if usize::from(id) < cfg.max_reassemblies {
                FragResult::Incomplete
            } else {
                FragResult::Dropped(FragDrop::TooMany)
            };
            assert_eq!(o, want);
        }
        assert_eq!(r.poll_at(), Some(Instant::ZERO + cfg.reassembly_timeout));
        let gone = r.expire(Instant::ZERO + cfg.reassembly_timeout);
        assert_eq!(gone.len(), cfg.max_reassemblies);
        assert!(gone.iter().all(|g| g.is_some()));
    }

    #[test]
    fn split_sizes() {
        let v = split(3008, 1500);
        assert_eq!(v, [(0, 1480, true), (1480, 1480, true), (2960, 48, false)]);
        assert_eq!(split(1480, 1500), [(0, 1480, false)]);
        assert_eq!(split(0, 1500), []);
    }
}
