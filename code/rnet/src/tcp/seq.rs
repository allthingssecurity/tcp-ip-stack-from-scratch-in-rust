//! Sequence numbers: 32-bit counters that wrap from 4294967295 to 0. Every
//! comparison is made modulo 2^32 (RFC 9293 3.4): `a < b` means "b is
//! less than 2^31 ahead of a". That is not an order (it is not transitive
//! across the whole circle), so `Seq` deliberately has no `PartialOrd`:
//! `a.lt(b)` reads like the RFC's `a < b` and cannot be confused with an
//! integer comparison that breaks at the wrap.

use std::fmt;
use std::ops::{Add, AddAssign, Sub};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Seq(pub u32);

impl Seq {
    /// `self < other` modulo 2^32: the signed distance is negative.
    pub fn lt(self, other: Seq) -> bool {
        (self.0.wrapping_sub(other.0) as i32) < 0
    }

    /// `self =< other` modulo 2^32.
    pub fn le(self, other: Seq) -> bool {
        self == other || self.lt(other)
    }

    pub fn gt(self, other: Seq) -> bool {
        other.lt(self)
    }

    pub fn ge(self, other: Seq) -> bool {
        other.le(self)
    }

    /// `lo =< self < hi`, the test every window check is made of.
    pub fn in_range(self, lo: Seq, hi: Seq) -> bool {
        lo.le(self) && self.lt(hi)
    }

    /// The later of two sequence numbers.
    pub fn max(self, other: Seq) -> Seq {
        if self.lt(other) { other } else { self }
    }

    pub fn min(self, other: Seq) -> Seq {
        if self.lt(other) { self } else { other }
    }
}

impl Add<u32> for Seq {
    type Output = Seq;
    fn add(self, n: u32) -> Seq {
        Seq(self.0.wrapping_add(n))
    }
}

impl AddAssign<u32> for Seq {
    fn add_assign(&mut self, n: u32) {
        *self = *self + n;
    }
}

/// `a - b`: how far `a` is ahead of `b`, in bytes. Callers make sure that
/// `b =< a`; otherwise the result is the long way round the circle.
impl Sub<Seq> for Seq {
    type Output = u32;
    fn sub(self, other: Seq) -> u32 {
        self.0.wrapping_sub(other.0)
    }
}

impl fmt::Display for Seq {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for Seq {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Seq({})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparisons_survive_the_wrap() {
        let a = Seq(u32::MAX - 10);
        let b = a + 20; // 9, past the wrap
        assert_eq!(b, Seq(9));
        assert!(a.lt(b) && a.le(b) && b.gt(a) && b.ge(a));
        assert!(!b.lt(a), "plain u32 comparison would say 9 < 4294967285");
        assert_eq!(b - a, 20);
        assert!(Seq(5).in_range(a, b));
        assert!(!b.in_range(a, b), "the upper end is excluded");
        assert_eq!(a.max(b), b);
        assert_eq!(b.min(a), a);
    }

    #[test]
    fn half_the_circle_is_the_limit() {
        let a = Seq(0);
        assert!(a.lt(Seq(0x7fff_ffff)), "2^31 - 1 ahead: later");
        // Exactly 2^31 apart, each looks earlier than the other: the
        // reason no window may be 2^31 bytes or larger.
        assert!(Seq(0x8000_0000).lt(a) && a.lt(Seq(0x8000_0000)));
        assert!(Seq(0x8000_0001).lt(a), "more than 2^31 ahead: earlier");
    }
}
