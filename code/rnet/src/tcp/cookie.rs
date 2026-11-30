//! SYN cookies (RFC 4987 3.6 and Appendix A; chapter 17). When a
//! listener's queue is full, the SYN-ACK's sequence number carries what
//! the connection needs and the stack keeps nothing; the ACK that
//! completes the handshake brings it back, and only then is a socket
//! made. The layout is Linux's (net/ipv4/syncookies.c at v7.0):
//!
//! ```text
//! ISS = H(k0, 4-tuple) + client's ISN + (minute << 24)
//!     + ((H(k1, 4-tuple, minute) + MSS index) mod 2^24)
//! ```
//!
//! `minute` counts minutes, so a cookie is good for its own minute and
//! the next one. The client's MSS goes in as an index into a table of
//! four values. Window scale and SACK permitted have no room there:
//! with timestamps they ride in the low 6 bits of the SYN-ACK's TSval,
//! which the peer echoes; without timestamps they are lost.

use super::Seq;
use super::isn::siphash24;
use crate::rng::Rng;
use crate::time::Instant;
use std::net::SocketAddrV4;

/// When the stack answers a SYN with a cookie (Linux's tcp_syncookies:
/// 0, 1 and 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynCookies {
    /// Never: a SYN beyond the backlog is dropped.
    Off,
    /// Only for a SYN that finds the listener's queue full (Linux's
    /// default).
    Overflow,
    /// For every SYN (for testing).
    Always,
}

impl std::str::FromStr for SynCookies {
    type Err = ();
    fn from_str(s: &str) -> Result<SynCookies, ()> {
        match s {
            "off" | "0" => Ok(SynCookies::Off),
            "on" | "1" | "overflow" => Ok(SynCookies::Overflow),
            "2" | "always" => Ok(SynCookies::Always),
            _ => Err(()),
        }
    }
}

/// Linux's msstab: 536, then the values most peers announce (the comment
/// there cites a 2011 survey; 1460 is the commonest).
pub const MSS_TABLE: [u16; 4] = [536, 1300, 1440, 1460];

const COOKIE_BITS: u32 = 24;
const COOKIE_MASK: u32 = (1 << COOKIE_BITS) - 1;
/// Linux's MAX_SYNCOOKIE_AGE: a cookie made in minute m is good in
/// minutes m and m + 1.
const MAX_AGE: u32 = 2;
const MINUTE_US: u64 = 60_000_000;

/// The low bits of a cookie SYN-ACK's TSval: the peer's window scale
/// (4 bits, 15 for none) and SACK permitted.
const TS_BITS: u32 = 6;
const TS_WSCALE_NONE: u32 = 0xf;
const TS_SACK: u32 = 1 << 4;

/// The secret keys; one per stack, from its seed.
#[derive(Debug, Clone)]
pub struct CookieJar {
    keys: [[u64; 2]; 2],
}

impl CookieJar {
    pub fn new(seed: u64) -> CookieJar {
        let mut r = Rng::new(seed ^ 0x636f_6f6b_6965_7321); // "cookies!"
        CookieJar {
            keys: [[r.next_u64(), r.next_u64()], [r.next_u64(), r.next_u64()]],
        }
    }

    fn hash(
        &self,
        k: usize,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        minute: u32,
    ) -> u32 {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&remote.ip().octets());
        b[4..8].copy_from_slice(&local.ip().octets());
        b[8..10].copy_from_slice(&remote.port().to_be_bytes());
        b[10..12].copy_from_slice(&local.port().to_be_bytes());
        b[12..].copy_from_slice(&minute.to_be_bytes());
        siphash24(self.keys[k], &b) as u32
    }

    /// The ISS for a SYN from `remote` with sequence number `isn` and
    /// MSS option `mss` (536 without one), and the MSS the cookie keeps:
    /// the largest table value not above it.
    pub fn make(
        &self,
        now: Instant,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        isn: Seq,
        mss: u16,
    ) -> (Seq, u16) {
        let i = MSS_TABLE.iter().rposition(|&m| m <= mss).unwrap_or(0);
        let minute = minute(now);
        let low = self.hash(1, local, remote, minute).wrapping_add(i as u32);
        let cookie = self
            .hash(0, local, remote, 0)
            .wrapping_add(isn.0)
            .wrapping_add(minute << COOKIE_BITS)
            .wrapping_add(low & COOKIE_MASK);
        (Seq(cookie), MSS_TABLE[i])
    }

    /// The ACK of a cookie SYN-ACK: SEG.ACK - 1 is the cookie, SEG.SEQ -
    /// 1 the client's ISN. The MSS it carries, if it is ours and fresh.
    pub fn check(
        &self,
        now: Instant,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        seq: Seq,
        ack: Seq,
    ) -> Option<u16> {
        let (cookie, isn) = (ack.0.wrapping_sub(1), seq.0.wrapping_sub(1));
        let c = cookie
            .wrapping_sub(self.hash(0, local, remote, 0))
            .wrapping_sub(isn);
        // What is left: (minute << 24) + (hash + index) mod 2^24.
        let now_minute = minute(now);
        let age = now_minute.wrapping_sub(c >> COOKIE_BITS) & (u32::MAX >> 24);
        if age >= MAX_AGE {
            return None;
        }
        let h = self.hash(1, local, remote, now_minute.wrapping_sub(age));
        let i = c.wrapping_sub(h) & COOKIE_MASK;
        MSS_TABLE.get(i as usize).copied()
    }
}

fn minute(now: Instant) -> u32 {
    (now.micros() / MINUTE_US) as u32
}

/// The TSval of a cookie SYN-ACK: `ts` with its low 6 bits replaced by
/// the peer's window scale and SACK permitted, and never later than
/// `ts` (later timestamps from the connection must not look older).
pub fn ts_encode(ts: u32, wscale: Option<u8>, sack: bool) -> u32 {
    let mut bits = wscale.map_or(TS_WSCALE_NONE, |w| u32::from(w.min(14)));
    if sack {
        bits |= TS_SACK;
    }
    let v = (ts >> TS_BITS << TS_BITS) | bits;
    if v > ts {
        v.wrapping_sub(1 << TS_BITS)
    } else {
        v
    }
}

/// The window scale and SACK permitted kept in an echoed TSval.
pub fn ts_decode(tsecr: u32) -> (Option<u8>, bool) {
    let w = tsecr & TS_WSCALE_NONE;
    let wscale = (w != TS_WSCALE_NONE).then_some(w as u8);
    (wscale, tsecr & TS_SACK != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::Duration;
    use std::net::Ipv4Addr;

    const SERVER: SocketAddrV4 =
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 7);
    const CLIENT: SocketAddrV4 =
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 40000);

    #[test]
    fn a_cookie_comes_back_with_its_mss() {
        let jar = CookieJar::new(5);
        let t0 = Instant::from_millis(3_600_000);
        let isn = Seq(4_000_000_000);
        for (offered, kept) in [(1460, 1460), (1448, 1440), (1400, 1300)] {
            let (iss, mss) = jar.make(t0, SERVER, CLIENT, isn, offered);
            assert_eq!(mss, kept);
            // The ACK: SEQ = ISN + 1, ACK = ISS + 1.
            let back = jar.check(t0, SERVER, CLIENT, isn + 1, iss + 1);
            assert_eq!(back, Some(kept));
        }
        assert_eq!(jar.make(t0, SERVER, CLIENT, isn, 100).1, 536);
    }

    #[test]
    fn forged_old_or_moved_cookies_fail() {
        let jar = CookieJar::new(5);
        let t0 = Instant::from_millis(3_600_000);
        let isn = Seq(77);
        let (iss, _) = jar.make(t0, SERVER, CLIENT, isn, 1460);
        let ok = |t, c, s, a| jar.check(t, SERVER, c, s, a).is_some();
        // Good in its minute and the next; not two minutes later.
        let (s, a) = (isn + 1, iss + 1);
        assert!(ok(t0 + Duration::from_secs(119), CLIENT, s, a));
        assert!(!ok(t0 + Duration::from_secs(120), CLIENT, s, a));
        // Another port, another key: no.
        let other = SocketAddrV4::new(*CLIENT.ip(), 40001);
        assert!(!ok(t0, other, s, a));
        // The client's ISN is only added, so one more is one less in the
        // MSS index (Linux's layout does the same): 1440 instead of 1460;
        // four more and the index leaves the table.
        let mss = |s| jar.check(t0, SERVER, CLIENT, s, a);
        assert_eq!(mss(isn + 2), Some(1440));
        assert_eq!(mss(isn + 5), None);
        let jar2 = CookieJar::new(6);
        assert!(jar2.check(t0, SERVER, CLIENT, isn + 1, iss + 1).is_none());
        // A blind guess passes the age test for 2 values of the top byte
        // in 256 and the index test for 4 values of the rest in 2^24: 8
        // in 2^32. None in 200,000 random ACKs.
        let mut rng = Rng::new(9);
        let hits = (0..200_000)
            .filter(|_| {
                let a = Seq(rng.next_u64() as u32);
                ok(t0, CLIENT, s, a)
            })
            .count();
        assert_eq!(hits, 0);
    }

    #[test]
    fn options_in_the_timestamp() {
        let ts = 1_000_000_123;
        let v = ts_encode(ts, Some(7), true);
        assert!(v <= ts && ts - v < 64);
        assert_eq!(ts_decode(v), (Some(7), true));
        let v = ts_encode(ts, None, false);
        assert!(v <= ts);
        assert_eq!(ts_decode(v), (None, false));
        // Low bits of `ts` below the options: one tick of 64 back.
        assert_eq!(ts_encode(64, Some(9), false), 9);
        assert_eq!(ts_encode(64 + 3, Some(9), false), 9);
        assert_eq!(ts_encode(128 + 10, Some(9), true), 128 + 9 + 16 - 64);
    }
}
