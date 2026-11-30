//! ARP (RFC 826): asking "who has 10.0.0.1?" on the link and remembering
//! the answers. Only Ethernet and IPv4, the one combination in use.
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-------------------------------+-------------------------------+
//! |    hardware type (1)          |    protocol type (0x0800)     |
//! +---------------+---------------+-------------------------------+
//! | hw len (6)    | proto len (4) |    operation (1 req, 2 reply) |
//! +---------------+---------------+-------------------------------+
//! |  sender MAC (6 bytes), sender IP (4), target MAC (6),         |
//! |  target IP (4): 28 bytes in all                               |
//! +---------------------------------------------------------------+
//! ```

use crate::eth::MacAddr;
use crate::time::{Duration, Instant};
use crate::wire::{be16, ip, put_ip, put16};
use std::collections::VecDeque;
use std::net::Ipv4Addr;

pub const PACKET_LEN: usize = 28;
pub const OP_REQUEST: u16 = 1;
pub const OP_REPLY: u16 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    pub op: u16,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArpError {
    Truncated,
    /// Not Ethernet (1) and IPv4 (0x0800) with lengths 6 and 4.
    Unsupported,
}

fn mac_at(b: &[u8], at: usize) -> MacAddr {
    let mut m = [0; 6];
    m.copy_from_slice(&b[at..at + 6]);
    MacAddr(m)
}

impl ArpPacket {
    /// Parses an ARP payload. Bytes after the 28 (Ethernet padding) are
    /// ignored.
    pub fn parse(b: &[u8]) -> Result<ArpPacket, ArpError> {
        let b = b.get(..PACKET_LEN).ok_or(ArpError::Truncated)?;
        // RFC 826, "Packet Reception": check ar$hrd, ar$pro and the
        // lengths before trusting anything else.
        let ok = be16(b, 0) == Some(1)
            && be16(b, 2) == Some(0x0800)
            && b[4] == 6
            && b[5] == 4;
        if !ok {
            return Err(ArpError::Unsupported);
        }
        Ok(ArpPacket {
            op: be16(b, 6).ok_or(ArpError::Truncated)?,
            sender_mac: mac_at(b, 8),
            sender_ip: ip(b, 14).ok_or(ArpError::Truncated)?,
            target_mac: mac_at(b, 18),
            target_ip: ip(b, 24).ok_or(ArpError::Truncated)?,
        })
    }

    /// Writes the 28 bytes at the start of `out`.
    pub fn write(&self, out: &mut [u8]) {
        put16(out, 0, 1);
        put16(out, 2, 0x0800);
        out[4] = 6;
        out[5] = 4;
        put16(out, 6, self.op);
        out[8..14].copy_from_slice(&self.sender_mac.0);
        put_ip(out, 14, self.sender_ip);
        out[18..24].copy_from_slice(&self.target_mac.0);
        put_ip(out, 24, self.target_ip);
    }
}

#[derive(Debug, Clone)]
struct Entry {
    ip: Ipv4Addr,
    mac: MacAddr,
    expires: Instant,
    /// Configured, not learned (`ArpConfig::static_entries`).
    permanent: bool,
}

/// An address we have asked for and not heard back about, with the IP
/// packets waiting for the answer.
#[derive(Debug)]
struct Pending {
    ip: Ipv4Addr,
    packets: VecDeque<Vec<u8>>,
    next_request: Instant,
    requests: u32,
}

/// What `poll` wants done for an unresolved address.
#[derive(Debug, PartialEq, Eq)]
pub enum ArpAction {
    /// Send (another) request for this address.
    Request(Ipv4Addr),
    /// We gave up; this many queued packets were dropped.
    GaveUp(Ipv4Addr, usize),
}

/// The neighbour cache: IP to MAC for addresses on our link.
#[derive(Debug)]
pub struct ArpCache {
    entries: Vec<Entry>,
    pending: Vec<Pending>,
    lifetime: Duration,
    retry: Duration,
    max_requests: u32,
    queue_len: usize,
    max_entries: usize,
}

impl ArpCache {
    pub fn new(cfg: &crate::config::ArpConfig) -> ArpCache {
        let statics = cfg.static_entries.iter().map(|&(ip, mac)| Entry {
            ip,
            mac,
            expires: Instant::ZERO,
            permanent: true,
        });
        ArpCache {
            entries: statics.collect(),
            pending: Vec::new(),
            lifetime: cfg.entry_lifetime,
            retry: cfg.retry_interval,
            max_requests: cfg.max_requests.max(1),
            queue_len: cfg.queue_len.max(1),
            max_entries: cfg.max_entries.max(1),
        }
    }

    /// The MAC for `ip`, if we know it and it has not expired.
    pub fn lookup(&self, now: Instant, ip: Ipv4Addr) -> Option<MacAddr> {
        self.entries
            .iter()
            .find(|e| e.ip == ip && (e.permanent || e.expires > now))
            .map(|e| e.mac)
    }

    /// Whether we hold an entry (even an expired one) for `ip`. RFC 826
    /// calls updating such an entry "merging".
    pub fn has(&self, ip: Ipv4Addr) -> bool {
        self.entries.iter().any(|e| e.ip == ip)
    }

    /// Whether packets for `ip` are queued, waiting for an answer (TCP
    /// does not retransmit a segment whose first copy still waits here).
    pub fn is_pending(&self, ip: Ipv4Addr) -> bool {
        self.pending.iter().any(|p| p.ip == ip)
    }

    /// Records `ip` at `mac` and returns the packets that were waiting for
    /// it, in the order they were queued.
    pub fn insert(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        mac: MacAddr,
    ) -> Vec<Vec<u8>> {
        // A host's address is never a group address. Believing one would
        // send unicast IP in link broadcasts, which RFC 1122 3.3.6
        // forbids (smoltcp drops such ARP packets too). Chapter 17's
        // fuzzer found it in its first second.
        if mac.is_multicast() {
            return Vec::new();
        }
        let expires = now + self.lifetime;
        if let Some(e) = self.entries.iter_mut().find(|e| e.ip == ip) {
            // What the link says never overrides what we were told.
            if !e.permanent {
                e.mac = mac;
                e.expires = expires;
            }
        } else {
            if self.entries.len() >= self.max_entries {
                // Evict the learned entry closest to expiry.
                if let Some(i) = (0..self.entries.len())
                    .filter(|&i| !self.entries[i].permanent)
                    .min_by_key(|&i| self.entries[i].expires)
                {
                    self.entries.swap_remove(i);
                }
            }
            let permanent = false;
            self.entries.push(Entry {
                ip,
                mac,
                expires,
                permanent,
            });
        }
        match self.pending.iter().position(|p| p.ip == ip) {
            Some(i) => self.pending.swap_remove(i).packets.into(),
            None => Vec::new(),
        }
    }

    /// Queues an IP packet for an address we cannot reach yet. Returns
    /// true when a request should go out now (first packet for it), and
    /// the number of older packets dropped to make room.
    pub fn enqueue(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        packet: Vec<u8>,
    ) -> (bool, usize) {
        if let Some(p) = self.pending.iter_mut().find(|p| p.ip == ip) {
            let mut dropped = 0;
            while p.packets.len() >= self.queue_len {
                p.packets.pop_front();
                dropped += 1;
            }
            p.packets.push_back(packet);
            return (false, dropped);
        }
        self.pending.push(Pending {
            ip,
            packets: VecDeque::from([packet]),
            next_request: now + self.retry,
            requests: 1,
        });
        (true, 0)
    }

    /// Timers: repeat requests once a second, give up after
    /// `max_requests`.
    pub fn poll(&mut self, now: Instant) -> Vec<ArpAction> {
        let mut actions = Vec::new();
        let max = self.max_requests;
        let retry = self.retry;
        self.pending.retain_mut(|p| {
            if p.next_request > now {
                return true;
            }
            if p.requests >= max {
                actions.push(ArpAction::GaveUp(p.ip, p.packets.len()));
                return false;
            }
            p.requests += 1;
            p.next_request = now + retry;
            actions.push(ArpAction::Request(p.ip));
            true
        });
        actions
    }

    /// When `poll` next has work.
    pub fn poll_at(&self) -> Option<Instant> {
        self.pending.iter().map(|p| p.next_request).min()
    }

    /// The live entries with the time each has left (`Duration::MAX`
    /// for a static one).
    pub fn entries(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = (Ipv4Addr, MacAddr, Duration)> + '_ {
        self.entries
            .iter()
            .filter(move |e| e.permanent || e.expires > now)
            .map(move |e| {
                let left = match e.permanent {
                    true => Duration::MAX,
                    false => e.expires - now,
                };
                (e.ip, e.mac, left)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    #[test]
    fn round_trip_and_reject() {
        let p = ArpPacket {
            op: OP_REQUEST,
            sender_mac: MacAddr([2, 0, 0, 0, 0, 1]),
            sender_ip: ip(1),
            target_mac: MacAddr::ZERO,
            target_ip: ip(2),
        };
        let mut b = [0u8; 28];
        p.write(&mut b);
        assert_eq!(ArpPacket::parse(&b), Ok(p));
        assert_eq!(ArpPacket::parse(&b[..27]), Err(ArpError::Truncated));
        b[5] = 16; // an IPv6-sized protocol address
        assert_eq!(ArpPacket::parse(&b), Err(ArpError::Unsupported));
    }

    #[test]
    fn queue_then_resolve_then_expire() {
        let mut cfg = Config::default().arp;
        cfg.queue_len = 3;
        let mut c = ArpCache::new(&cfg);
        let t0 = Instant::ZERO;
        assert_eq!(c.enqueue(t0, ip(1), vec![1]), (true, 0));
        assert_eq!(c.enqueue(t0, ip(1), vec![2]), (false, 0));
        assert_eq!(c.enqueue(t0, ip(1), vec![3]), (false, 0));
        assert_eq!(c.enqueue(t0, ip(1), vec![4]), (false, 1));
        let mac = MacAddr([2, 0, 0, 0, 0, 1]);
        assert_eq!(c.insert(t0, ip(1), mac), vec![vec![2], vec![3], vec![4]]);
        assert_eq!(c.lookup(t0, ip(1)), Some(mac));
        let later = t0 + cfg.entry_lifetime;
        assert_eq!(c.lookup(later, ip(1)), None);
        assert!(c.has(ip(1)));
    }

    #[test]
    fn retries_once_a_second_then_gives_up() {
        let mut c = ArpCache::new(&Config::default().arp);
        let s = |n: u64| Instant::from_millis(n * 1000);
        c.enqueue(s(0), ip(9), vec![0]);
        assert!(c.poll(Instant::from_millis(999)).is_empty());
        assert_eq!(c.poll(s(1)), vec![ArpAction::Request(ip(9))]);
        assert_eq!(c.poll(s(2)), vec![ArpAction::Request(ip(9))]);
        assert_eq!(c.poll(s(3)), vec![ArpAction::GaveUp(ip(9), 1)]);
        assert_eq!(c.poll_at(), None);
    }

    #[test]
    fn static_entries_stay() {
        let gw = MacAddr([0x42, 1, 10, 128, 0, 1]);
        let mut cfg = Config::default().arp;
        cfg.static_entries = vec![(ip(1), gw)];
        cfg.max_entries = 1;
        let mut c = ArpCache::new(&cfg);
        let late = Instant::from_millis(10_000_000);
        assert_eq!(c.lookup(late, ip(1)), Some(gw), "never expires");
        c.insert(late, ip(1), MacAddr([2, 0, 0, 0, 0, 9]));
        assert_eq!(c.lookup(late, ip(1)), Some(gw), "not replaced");
        c.insert(late, ip(2), gw);
        c.insert(late, ip(3), gw);
        assert!(c.has(ip(1)) && !c.has(ip(2)), "not evicted");
        let left: Vec<_> = c.entries(late).map(|e| e.2).collect();
        assert!(left.contains(&Duration::MAX));
    }

    #[test]
    fn group_addresses_are_not_learned() {
        let mut c = ArpCache::new(&Config::default().arp);
        let t0 = Instant::ZERO;
        c.enqueue(t0, ip(1), vec![1]);
        for mac in [MacAddr::BROADCAST, MacAddr([0x01, 0, 0x5e, 0, 0, 1])] {
            assert!(c.insert(t0, ip(1), mac).is_empty());
            assert_eq!(c.lookup(t0, ip(1)), None);
        }
        assert!(c.is_pending(ip(1)), "still waiting for a real answer");
        let mac = MacAddr([2, 0, 0, 0, 0, 1]);
        assert_eq!(c.insert(t0, ip(1), mac), vec![vec![1]]);
    }

    #[test]
    fn full_cache_evicts_the_oldest() {
        let mut cfg = Config::default().arp;
        cfg.max_entries = 2;
        let mut c = ArpCache::new(&cfg);
        let m = MacAddr([2, 0, 0, 0, 0, 9]);
        c.insert(Instant::from_millis(0), ip(1), m);
        c.insert(Instant::from_millis(1), ip(2), m);
        c.insert(Instant::from_millis(2), ip(3), m);
        assert!(!c.has(ip(1)) && c.has(ip(2)) && c.has(ip(3)));
    }
}
