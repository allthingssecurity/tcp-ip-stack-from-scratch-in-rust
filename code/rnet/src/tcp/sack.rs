//! Selective acknowledgment (RFC 2018) and the loss recovery built on it
//! (RFC 6675).
//!
//! The receiver's half, `Reported`, remembers which out-of-order blocks
//! it told the peer about most recently, because RFC 2018 4 wants the
//! newest block first and the others repeated after it. The sender's
//! half, `Scoreboard`, keeps the blocks the peer reported as sorted,
//! disjoint ranges above SND.UNA: RFC 6675 3 suggests ranges rather than
//! a mark per segment, and ranges do not care where segment boundaries
//! fell (rnet's retransmissions cut new ones).

use super::Seq;

/// Blocks in one SACK option: 4 fit in 40 bytes of options, 3 next to a
/// timestamp (RFC 2018 3).
pub const MAX_BLOCKS: usize = 4;

/// Out-of-order ranges reported by the peer, above SND.UNA.
#[derive(Debug, Default, Clone)]
pub struct Scoreboard {
    /// Sorted, disjoint, never touching (touching ranges are merged).
    ranges: Vec<(Seq, Seq)>,
    /// Bytes in `ranges`.
    sacked: u32,
}

/// Is the block `l..r` non-empty and inside `una..nxt`? Each of `una =<
/// l`, `l < r` and `r =< nxt` taken modulo 2^32 says "less than 2^31
/// ahead", and the three do not add up: a block 2^31 - 1 bytes long can
/// pass all of them on a window of 0 bytes (chapter 17's fuzzer sent
/// one). Offsets from SND.UNA are plain integers below 2^32, so their
/// order is an order, and the window bounds both.
fn inside(l: Seq, r: Seq, una: Seq, nxt: Seq) -> bool {
    let (lo, hi, wnd) = (l - una, r - una, nxt - una);
    lo < hi && hi <= wnd
}

/// Ranges the scoreboard keeps at most; a peer cannot make it grow
/// beyond what 64 KiB of single bytes would need, and real peers report
/// far fewer (rnet's own receiver queues 32 pieces).
const MAX_RANGES: usize = 64;

impl Scoreboard {
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Bytes SACKed above SND.UNA.
    pub fn sacked(&self) -> u32 {
        self.sacked
    }

    pub fn ranges(&self) -> &[(Seq, Seq)] {
        &self.ranges
    }

    /// The highest sequence number any block covered (RFC 6675's "highest
    /// octet covered by any received SACK", plus one).
    pub fn high(&self) -> Option<Seq> {
        self.ranges.last().map(|r| r.1)
    }

    pub fn clear(&mut self) {
        self.ranges.clear();
        self.sacked = 0;
    }

    /// RFC 6675 `Update()`: records the blocks of one ACK. Blocks that are
    /// not inside `una..=nxt` are ignored: below SND.UNA they are D-SACKs
    /// (RFC 2883) or old, above SND.NXT they acknowledge data never sent.
    /// Returns how many bytes were SACKed for the first time.
    pub fn update(&mut self, blocks: &[(Seq, Seq)], una: Seq, nxt: Seq) -> u32 {
        let before = self.sacked;
        for &(l, r) in blocks {
            if inside(l, r, una, nxt) {
                self.insert(l, r);
            }
        }
        self.sacked - before
    }

    fn insert(&mut self, mut l: Seq, mut r: Seq) {
        let mut keep = Vec::with_capacity(self.ranges.len() + 1);
        for &(a, b) in &self.ranges {
            if b.lt(l) || r.lt(a) {
                keep.push((a, b));
            } else {
                l = l.min(a);
                r = r.max(b);
            }
        }
        if keep.len() >= MAX_RANGES {
            return; // full: forget this block, as a receiver may
        }
        let at = keep.partition_point(|(a, _)| a.lt(l));
        keep.insert(at, (l, r));
        self.ranges = keep;
        self.sacked = self.ranges.iter().map(|&(a, b)| b - a).sum();
    }

    /// The cumulative ACK moved to `una`: forget what it covers.
    pub fn ack_to(&mut self, una: Seq) {
        self.ranges.retain_mut(|(a, b)| {
            if b.le(una) {
                return false;
            }
            if a.lt(una) {
                *a = una;
            }
            true
        });
        self.sacked = self.ranges.iter().map(|&(a, b)| b - a).sum();
    }

    /// Bytes SACKed inside `from..to`.
    pub fn sacked_in(&self, from: Seq, to: Seq) -> u32 {
        let mut n = 0;
        for &(a, b) in &self.ranges {
            let (a, b) = (a.max(from), b.min(to));
            if a.lt(b) {
                n += b - a;
            }
        }
        n
    }

    /// The SACKed range that contains `s`, if any.
    pub fn covering(&self, s: Seq) -> Option<(Seq, Seq)> {
        self.ranges
            .iter()
            .copied()
            .find(|&(a, b)| a.le(s) && s.lt(b))
    }

    /// RFC 6675 `IsLost()`, for every sequence number at once: the end of
    /// the range below which every unSACKed byte counts as lost. A byte is
    /// lost when `dupthresh` separate SACKed ranges lie above it, or more
    /// than `(dupthresh - 1) * smss` SACKed bytes. Both counts only grow
    /// towards lower sequence numbers, so one walk from the top finds the
    /// boundary: the left edge of the range where either count is reached.
    pub fn lost_below(&self, dupthresh: u32, smss: u32) -> Option<Seq> {
        let mut bytes = 0u32;
        for (i, &(a, b)) in self.ranges.iter().enumerate().rev() {
            bytes += b - a;
            let above = (self.ranges.len() - i) as u32;
            if above >= dupthresh || bytes > (dupthresh - 1) * smss {
                return Some(a);
            }
        }
        None
    }
}

/// The receiver's record of the blocks it reported, most recent first
/// (RFC 2018 4).
#[derive(Debug, Default, Clone)]
pub struct Reported {
    blocks: Vec<(Seq, Seq)>,
}

impl Reported {
    /// A segment starting at `seq` was queued out of order; `held` are
    /// the out-of-order blocks now held, as `RecvBuf::ooo_blocks` gives
    /// them. "The first SACK block ... MUST specify the contiguous block
    /// of data containing the segment which triggered this ACK"; the
    /// others repeat earlier first blocks that are still held and not
    /// part of one already listed.
    pub fn arrived(
        &mut self,
        seq: Seq,
        held: impl Iterator<Item = (Seq, Seq)> + Clone,
    ) {
        let mut out: Vec<(Seq, Seq)> = Vec::with_capacity(MAX_BLOCKS);
        let find = |s: Seq| held.clone().find(|&(a, b)| a.le(s) && s.lt(b));
        let firsts = std::iter::once(seq)
            .chain(self.blocks.iter().map(|b| b.0))
            .filter_map(find);
        for b in firsts {
            if out.len() == MAX_BLOCKS {
                break;
            }
            if !out.contains(&b) {
                out.push(b);
            }
        }
        self.blocks = out;
    }

    /// The blocks to send now, at most `max`: each remembered block as
    /// it stands in `held` today (pieces merge as data arrives, and data
    /// that went in order is no longer reported).
    pub fn current(
        &self,
        held: impl Iterator<Item = (Seq, Seq)> + Clone,
        max: usize,
    ) -> Vec<(Seq, Seq)> {
        let mut out: Vec<(Seq, Seq)> = Vec::with_capacity(max);
        for &(l, _) in &self.blocks {
            if out.len() == max {
                break;
            }
            let now = held.clone().find(|&(a, b)| a.le(l) && l.lt(b));
            if let Some(b) = now
                && !out.contains(&b)
            {
                out.push(b);
            }
        }
        out
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoreboard_merges_trims_and_finds_losses() {
        let mut sb = Scoreboard::default();
        let (una, nxt) = (Seq(1000), Seq(11000));
        // Segments of 1000 bytes; 2000..3000 and 4000..5000 lost, the
        // receiver reports 3000..4000, then 5000..7000.
        assert_eq!(sb.update(&[(Seq(3000), Seq(4000))], una, nxt), 1000);
        assert_eq!(sb.lost_below(3, 1000), None, "one block is no loss");
        let blocks = [(Seq(5000), Seq(7000)), (Seq(3000), Seq(4000))];
        assert_eq!(sb.update(&blocks, una, nxt), 2000, "only the new part");
        // 3000 bytes above 2000: more than 2 * SMSS, so 2000 is lost;
        // above 4000 only 2000 bytes in one range: not yet.
        assert_eq!(sb.lost_below(3, 1000), Some(Seq(3000)));
        assert_eq!(sb.sacked_in(Seq(2500), Seq(5500)), 1500);
        // One more segment above 4000 makes it lost too.
        sb.update(&[(Seq(7000), Seq(8000))], una, nxt);
        assert_eq!(
            sb.ranges(),
            [(Seq(3000), Seq(4000)), (Seq(5000), Seq(8000))]
        );
        assert_eq!(sb.lost_below(3, 1000), Some(Seq(5000)));
        // Bogus blocks: beyond SND.NXT, reversed, below SND.UNA (D-SACK).
        let bad = [
            (Seq(10000), Seq(12000)),
            (Seq(9000), Seq(8500)),
            (Seq(500), Seq(900)),
        ];
        assert_eq!(sb.update(&bad, una, nxt), 0);
        // The hole at 2000 is filled: the cumulative ACK jumps to 4000.
        sb.ack_to(Seq(4000));
        assert_eq!((sb.sacked(), sb.ranges().len()), (3000, 1));
        assert_eq!(sb.covering(Seq(6000)), Some((Seq(5000), Seq(8000))));
        assert_eq!(sb.high(), Some(Seq(8000)));
    }

    /// The blocks of chapter 17's three shrunk crash inputs
    /// (results/raw/ch17-crashes/), with SND.UNA and SND.NXT as they were
    /// when each ACK arrived. Each block passed the old test; none is
    /// inside the window.
    #[test]
    fn blocks_that_wrap_the_window_are_ignored() {
        let s = |l, r| (Seq(l), Seq(r));
        let cases = [
            // stack-0514c057ca087bad: a FIN before we sent anything.
            (
                1000001,
                1000001,
                [
                    s(1924752514, 4022763070),
                    s(1523028039, 3340979258),
                    s(2515835764, 904495614),
                    s(782241114, 2795644182),
                ]
                .to_vec(),
            ),
            // stack-8575a4cab375fa5b: 7,275 bytes in flight.
            (
                1000001,
                1007276,
                [
                    s(3390424003, 3694696907),
                    s(1867101256, 2970830457),
                    s(3752594502, 3031940709),
                ]
                .to_vec(),
            ),
            // stack-cbf9eee67c5a62a1: only our FIN outstanding.
            (
                1004001,
                1004002,
                [
                    s(521226057, 2638029077),
                    s(4091540098, 1936186048),
                    s(1374038279, 2016986943),
                    s(2659988584, 1361140022),
                ]
                .to_vec(),
            ),
        ];
        for (una, nxt, blocks) in cases {
            let mut sb = Scoreboard::default();
            assert_eq!(sb.update(&blocks, Seq(una), Seq(nxt)), 0);
            assert!(sb.is_empty(), "{blocks:?}");
        }
        // The smallest such block: 2^31 - 1 bytes on an empty window.
        let mut sb = Scoreboard::default();
        let (l, r) = (Seq(1 << 30), Seq((3 << 30) - 1));
        assert!(Seq(0).le(l) && l.lt(r) && r.le(Seq(0)), "the old test");
        assert_eq!(sb.update(&[(l, r)], Seq(0), Seq(0)), 0);
    }

    /// Whatever the blocks, every range stays inside the window and the
    /// count of SACKed bytes never exceeds it, across the wrap.
    #[test]
    fn random_blocks_keep_the_scoreboard_inside_the_window() {
        let mut rng = crate::rng::Rng::new(17);
        for round in 0..2000 {
            let una = Seq(rng.next_u64() as u32);
            let nxt = una + (rng.next_u64() as u32 % 70_000);
            let mut sb = Scoreboard::default();
            for _ in 0..8 {
                let mut blocks = Vec::new();
                for _ in 0..4 {
                    // Half near the window, half anywhere.
                    let pick = |rng: &mut crate::rng::Rng| {
                        let x = rng.next_u64() as u32;
                        if x & 1 == 0 {
                            una + (x >> 1) % 80_000
                        } else {
                            Seq(x)
                        }
                    };
                    blocks.push((pick(&mut rng), pick(&mut rng)));
                }
                sb.update(&blocks, una, nxt);
                let mut total = 0u64;
                for &(a, b) in sb.ranges() {
                    assert!(inside(a, b, una, nxt), "round {round}");
                    total += u64::from(b - a);
                }
                assert_eq!(u64::from(sb.sacked()), total);
                assert!(sb.sacked() <= nxt - una);
                assert!(sb.sacked_in(una, nxt) <= nxt - una);
            }
        }
    }

    #[test]
    fn many_small_blocks_count_by_number() {
        let mut sb = Scoreboard::default();
        // Three separate 100-byte pieces above 0: three ranges reach
        // DupThresh although the bytes do not exceed 2 * SMSS.
        let b = [(Seq(200), Seq(300)), (Seq(400), Seq(500))];
        sb.update(&b, Seq(0), Seq(1000));
        assert_eq!(sb.lost_below(3, 1460), None);
        sb.update(&[(Seq(600), Seq(700))], Seq(0), Seq(1000));
        assert_eq!(sb.lost_below(3, 1460), Some(Seq(200)));
    }

    #[test]
    fn receiver_reports_newest_first() {
        let mut r = Reported::default();
        let mut held = vec![(Seq(2000), Seq(3000))];
        r.arrived(Seq(2000), held.iter().copied());
        held.push((Seq(4000), Seq(5000)));
        r.arrived(Seq(4000), held.iter().copied());
        held.push((Seq(6000), Seq(7000)));
        r.arrived(Seq(6000), held.iter().copied());
        let now = r.current(held.iter().copied(), 3);
        assert_eq!(
            now,
            [
                (Seq(6000), Seq(7000)),
                (Seq(4000), Seq(5000)),
                (Seq(2000), Seq(3000))
            ]
        );
        // 3000..4000 arrives and joins two blocks: the joined block comes
        // first, the 6000 block second.
        held = vec![(Seq(2000), Seq(5000)), (Seq(6000), Seq(7000))];
        r.arrived(Seq(3000), held.iter().copied());
        let now = r.current(held.iter().copied(), 3);
        assert_eq!(now, [(Seq(2000), Seq(5000)), (Seq(6000), Seq(7000))]);
        // The hole before 2000 is filled: only 6000 is still out of order.
        held = vec![(Seq(6000), Seq(7000))];
        assert_eq!(
            r.current(held.iter().copied(), 3),
            [(Seq(6000), Seq(7000))]
        );
        // At most `max` blocks.
        assert_eq!(r.current(held.iter().copied(), 0), []);
    }
}
