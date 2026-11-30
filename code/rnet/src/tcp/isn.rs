//! Initial sequence numbers (RFC 9293 3.4.1, which absorbed RFC 6528):
//!
//! ```text
//! ISN = M + F(localip, localport, remoteip, remoteport, secretkey)
//! ```
//!
//! M is a clock that ticks every 4 microseconds, so a new incarnation of
//! a connection starts ahead of the old one's segments; F is a keyed hash,
//! so an attacker who sees our ISN for one connection learns nothing about
//! another's. Linux uses SipHash for F (net/core/secure_seq.c) and a 64 ns
//! clock for M. rnet uses SipHash-2-4 too, keyed from the stack's seed.

use super::Seq;
use crate::rng::Rng;
use crate::time::Instant;
use std::net::SocketAddrV4;

/// SipHash-2-4 (Aumasson and Bernstein, 2012) of `data` under `key`.
pub fn siphash24(key: [u64; 2], data: &[u8]) -> u64 {
    let mut v = [
        key[0] ^ 0x736f_6d65_7073_6575,
        key[1] ^ 0x646f_7261_6e64_6f6d,
        key[0] ^ 0x6c79_6765_6e65_7261,
        key[1] ^ 0x7465_6462_7974_6573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut words = data.chunks_exact(8);
    for w in &mut words {
        let mut b = [0u8; 8];
        b.copy_from_slice(w);
        let m = u64::from_le_bytes(b);
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    // The last word: the leftover bytes, and the length in the top byte.
    let mut last = [0u8; 8];
    let rest = words.remainder();
    last[..rest.len()].copy_from_slice(rest);
    let m = u64::from_le_bytes(last) | ((data.len() as u64) << 56);
    v[3] ^= m;
    round(&mut v);
    round(&mut v);
    v[0] ^= m;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// Picks ISNs for one stack.
#[derive(Debug, Clone)]
pub struct IsnGen {
    key: [u64; 2],
    fixed: Option<u32>,
}

impl IsnGen {
    /// The key comes from the stack's seed, through a generator of its
    /// own, so that adding TCP did not change the ports and IDs earlier
    /// chapters' runs got from the same seed. `fixed` replaces the whole
    /// formula (chapter 7 forces a wraparound with it).
    pub fn new(seed: u64, fixed: Option<u32>) -> IsnGen {
        let mut r = Rng::new(seed ^ 0x6973_6e5f_6b65_7973); // "isn_keys"
        IsnGen {
            key: [r.next_u64(), r.next_u64()],
            fixed,
        }
    }

    pub fn isn(
        &self,
        now: Instant,
        local: SocketAddrV4,
        remote: SocketAddrV4,
    ) -> Seq {
        if let Some(isn) = self.fixed {
            return Seq(isn);
        }
        let mut t = [0u8; 12];
        t[0..4].copy_from_slice(&local.ip().octets());
        t[4..8].copy_from_slice(&remote.ip().octets());
        t[8..10].copy_from_slice(&local.port().to_be_bytes());
        t[10..12].copy_from_slice(&remote.port().to_be_bytes());
        let f = siphash24(self.key, &t) as u32;
        // M: RFC 9293 3.4.1's 4-microsecond clock (MUST-8).
        let m = (now.micros() / 4) as u32;
        Seq(m.wrapping_add(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn siphash_reference_vectors() {
        // From the SipHash paper's appendix: key 00..0f, messages of 0
        // and 15 bytes 00, 01, ...
        let key = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
        assert_eq!(siphash24(key, &[]), 0x726f_db47_dd0e_0e31);
        let msg: Vec<u8> = (0..15).collect();
        assert_eq!(siphash24(key, &msg), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn isn_moves_with_the_clock_and_the_ports() {
        let g = IsnGen::new(1, None);
        let a = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40000);
        let b = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 80);
        let t0 = Instant::ZERO;
        let i0 = g.isn(t0, a, b);
        // One second later: 250,000 ticks of the 4 us clock.
        let i1 = g.isn(Instant::from_millis(1000), a, b);
        assert_eq!(i1 - i0, 250_000);
        // Another port: an unrelated number.
        let c = SocketAddrV4::new(*a.ip(), 40001);
        assert_ne!(g.isn(t0, c, b), i0);
        // Another seed: another key.
        assert_ne!(IsnGen::new(2, None).isn(t0, a, b), i0);
        assert_eq!(IsnGen::new(2, Some(7)).isn(t0, a, b), Seq(7));
    }
}
