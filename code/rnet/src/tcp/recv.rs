//! The receive side of a connection: bytes that arrived in order and wait
//! for the application, and segments that arrived early and wait for the
//! hole before them to be filled (the reassembly queue).
//!
//! Every byte we hold sits inside the window we advertised, so the window
//! is the buffer's free space minus nothing: out-of-order data occupies
//! space the window already offered, and accepting it never moves the
//! window's right edge to the left (RFC 9293 3.8.6 asks a receiver not to
//! shrink the window).

use super::Seq;
use std::collections::VecDeque;

/// Gaps the reassembly queue tracks at most (smoltcp allows 4 or 32); a
/// segment that would need more is dropped and sent again by the peer.
pub const MAX_SEGMENTS: usize = 32;

#[derive(Debug)]
pub struct RecvBuf {
    /// In order, not yet read by the application.
    data: VecDeque<u8>,
    /// Out of order: sorted, not overlapping, all after RCV.NXT.
    ooo: Vec<(Seq, Vec<u8>)>,
    cap: usize,
}

/// What `insert` did with a segment's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inserted {
    /// RCV.NXT moved forward this far (the segment and any queued data it
    /// joined up with).
    pub advanced: u32,
    /// The segment left a gap before it, or filled (part of) one: RFC 5681
    /// 4.2 wants an immediate ACK for both.
    pub out_of_order: bool,
    pub filled_gap: bool,
}

impl RecvBuf {
    pub fn new(cap: usize) -> RecvBuf {
        RecvBuf {
            data: VecDeque::new(),
            ooo: Vec::new(),
            cap,
        }
    }

    /// The receive window: the space the application has not filled.
    pub fn window(&self) -> u32 {
        self.cap.saturating_sub(self.data.len()) as u32
    }

    /// RCV.BUFF: the buffer's size (receiver SWS avoidance needs it).
    pub fn capacity(&self) -> usize {
        self.cap
    }

    pub fn readable(&self) -> usize {
        self.data.len()
    }

    /// Bytes held out of order, and in how many pieces.
    pub fn out_of_order(&self) -> (usize, usize) {
        (self.ooo.iter().map(|(_, d)| d.len()).sum(), self.ooo.len())
    }

    /// The blocks held out of order, as (left, right) edges: what SACK
    /// will report (chapter 12).
    pub fn ooo_blocks(&self) -> impl Iterator<Item = (Seq, Seq)> + Clone + '_ {
        self.ooo.iter().map(|(s, d)| (*s, *s + d.len() as u32))
    }

    /// Takes the data of a segment that starts at `seq`, given the current
    /// RCV.NXT. Bytes before RCV.NXT (already received) and beyond the
    /// window are cut off first.
    pub fn insert(&mut self, rcv_nxt: Seq, seq: Seq, data: &[u8]) -> Inserted {
        self.insert_upto(rcv_nxt, rcv_nxt + self.window(), seq, data)
    }

    /// `insert` with the window's right edge given: with window scaling
    /// the window offered can exceed the free space by less than one
    /// unit of the scale (RFC 7323 2.4: the edge never moves left), and
    /// what the peer sends inside it is taken.
    pub fn insert_upto(
        &mut self,
        rcv_nxt: Seq,
        wnd_end: Seq,
        seq: Seq,
        data: &[u8],
    ) -> Inserted {
        let mut out = Inserted {
            advanced: 0,
            out_of_order: false,
            filled_gap: false,
        };
        let (mut seq, mut data) = (seq, data);
        if seq.lt(rcv_nxt) {
            let skip = (rcv_nxt - seq) as usize;
            data = data.get(skip..).unwrap_or(&[]);
            seq = rcv_nxt;
        }
        let room = (wnd_end - seq) as usize;
        if !seq.lt(wnd_end) || data.is_empty() {
            return out;
        }
        let data = &data[..data.len().min(room)];
        if seq != rcv_nxt {
            out.out_of_order = true;
            self.queue(seq, data);
            return out;
        }
        self.data.extend(data);
        let mut next = rcv_nxt + data.len() as u32;
        // Pull in queued pieces that now join up, trimming any overlap.
        while let Some((s, _)) = self.ooo.first() {
            if s.gt(next) {
                break;
            }
            let (s, d) = self.ooo.remove(0);
            out.filled_gap = true;
            let skip = (next - s) as usize;
            if let Some(rest) = d.get(skip..) {
                self.data.extend(rest);
                next += rest.len() as u32;
            }
        }
        out.advanced = next - rcv_nxt;
        out
    }

    /// Adds an out-of-order piece, merging it with any it overlaps or
    /// touches, so the queue stays sorted and disjoint.
    fn queue(&mut self, seq: Seq, data: &[u8]) {
        let (mut lo, mut hi) = (seq, seq + data.len() as u32);
        let mut merged = data.to_vec();
        let mut keep = Vec::with_capacity(self.ooo.len() + 1);
        for (s, d) in self.ooo.drain(..) {
            let e = s + d.len() as u32;
            if e.lt(lo) || hi.lt(s) {
                keep.push((s, d));
                continue;
            }
            // Overlapping or adjacent: splice the old piece around ours.
            if s.lt(lo) {
                let mut m = d[..(lo - s) as usize].to_vec();
                m.extend_from_slice(&merged);
                merged = m;
                lo = s;
            }
            if hi.lt(e) {
                merged.extend_from_slice(&d[(hi - s) as usize..]);
                hi = e;
            }
        }
        if keep.len() >= MAX_SEGMENTS {
            self.ooo = keep;
            return;
        }
        let at = keep.partition_point(|(s, _)| s.lt(lo));
        keep.insert(at, (lo, merged));
        self.ooo = keep;
    }

    /// Copies up to `buf.len()` in-order bytes out for the application.
    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.data.len());
        for (d, s) in buf.iter_mut().zip(self.data.drain(..n)) {
            *d = s;
        }
        n
    }

    /// Throws away what the application will never read (the socket was
    /// closed), so the window stays open until the connection ends.
    pub fn discard(&mut self) {
        self.data.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_then_gap_then_fill() {
        let mut r = RecvBuf::new(100);
        let n = Seq(u32::MAX - 2); // wraps inside this test
        let i = r.insert(n, n, b"abc");
        assert_eq!((i.advanced, i.out_of_order), (3, false));
        let n = n + 3;
        // "ghi" arrives before "def".
        let i = r.insert(n, n + 3, b"ghi");
        assert_eq!((i.advanced, i.out_of_order), (0, true));
        assert_eq!(r.out_of_order(), (3, 1));
        assert_eq!(r.window(), 97, "queued data does not shrink it");
        let i = r.insert(n, n, b"def");
        assert_eq!((i.advanced, i.filled_gap), (6, true));
        let mut buf = [0u8; 16];
        assert_eq!(r.read(&mut buf), 9);
        assert_eq!(&buf[..9], b"abcdefghi");
        assert_eq!(r.window(), 100);
    }

    #[test]
    fn duplicates_and_window_are_trimmed() {
        let mut r = RecvBuf::new(10);
        let n = Seq(1000);
        // Starts 2 bytes before RCV.NXT: only "cd.." is new.
        let i = r.insert(n, Seq(998), b"abcdefghijklmn");
        assert_eq!(i.advanced, 10, "cut at the window's right edge");
        let mut buf = [0u8; 16];
        assert_eq!(r.read(&mut buf), 10);
        assert_eq!(&buf[..10], b"cdefghijkl");
        // Entirely old data: nothing happens.
        let n = n + 10;
        assert_eq!(r.insert(n, Seq(995), b"xy").advanced, 0);
        // Beyond the window: dropped.
        let i = r.insert(n, n + 10, b"z");
        assert!(!i.out_of_order && r.out_of_order() == (0, 0));
    }

    #[test]
    fn overlapping_pieces_merge() {
        let mut r = RecvBuf::new(100);
        let n = Seq(0);
        r.insert(n, Seq(10), b"KLMN");
        r.insert(n, Seq(20), b"UV");
        r.insert(n, Seq(12), b"mnopqrst"); // overlaps one, touches other
        assert_eq!(r.out_of_order(), (12, 1));
        let blocks: Vec<_> = r.ooo_blocks().collect();
        assert_eq!(blocks, [(Seq(10), Seq(22))]);
        r.insert(n, Seq(5), b"F");
        assert_eq!(r.out_of_order(), (13, 2));
        let i = r.insert(n, n, b"0123456789");
        assert_eq!(i.advanced, 22, "joined up with both pieces");
        let mut buf = [0u8; 32];
        let k = r.read(&mut buf);
        assert_eq!(&buf[..k], b"0123456789KLmnopqrstUV");
    }
}
