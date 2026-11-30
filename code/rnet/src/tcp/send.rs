//! The send side's memory: the bytes the application handed us that the
//! peer has not acknowledged yet, from SND.UNA on (sent and in flight
//! first, then not yet sent), and a record of each transmission, which is
//! what RTT samples and Karn's rule need.

use super::Seq;
use crate::time::Instant;
use std::collections::VecDeque;

#[derive(Debug)]
pub struct SendBuf {
    data: VecDeque<u8>,
    /// Sequence number of `data[0]`.
    start: Seq,
    cap: usize,
}

impl SendBuf {
    pub fn new(cap: usize) -> SendBuf {
        SendBuf {
            data: VecDeque::new(),
            start: Seq(0),
            cap,
        }
    }

    /// Sets the sequence number of the first data byte (ISS + 1, once the
    /// ISS is chosen). Data queued before that keeps its place.
    pub fn set_start(&mut self, s: Seq) {
        self.start = s;
    }

    pub fn start(&self) -> Seq {
        self.start
    }

    /// One past the last byte queued.
    pub fn end(&self) -> Seq {
        self.start + self.data.len() as u32
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn free(&self) -> usize {
        self.cap.saturating_sub(self.data.len())
    }

    /// Queues as much of `b` as fits; returns how much that was.
    pub fn write(&mut self, b: &[u8]) -> usize {
        let n = b.len().min(self.free());
        self.data.extend(&b[..n]);
        n
    }

    /// Forgets everything before `ack` (it was acknowledged).
    pub fn ack_to(&mut self, ack: Seq) {
        if ack.le(self.start) {
            return;
        }
        let n = ((ack - self.start) as usize).min(self.data.len());
        self.data.drain(..n);
        self.start += n as u32;
    }

    /// Appends up to `len` bytes starting at sequence number `seq` to
    /// `out`; returns how many there were.
    pub fn copy_out(&self, seq: Seq, len: usize, out: &mut Vec<u8>) -> usize {
        if seq.lt(self.start) {
            return 0;
        }
        // A sequence number past the end is a caller's bug (chapter 17's
        // fuzzer found one, made by SACK blocks the scoreboard should
        // have refused): loud in tests and fuzzing, never a panic in a
        // release build, where a slice bound would be one.
        let off = (seq - self.start) as usize;
        debug_assert!(off <= self.data.len(), "copy_out past the end");
        let off = off.min(self.data.len());
        let n = len.min(self.data.len() - off);
        out.extend(self.data.range(off..off + n));
        n
    }
}

/// One transmission of new sequence space (data, SYN or FIN): what was
/// sent, when, and whether any of it has been sent again since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    pub seq: Seq,
    pub end: Seq,
    pub at: Instant,
    /// Sent again since (or held in a host queue so long that the timer
    /// fired): its RTT is ambiguous, Karn's rule takes no sample from it.
    pub retransmitted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_ack_copy() {
        let mut s = SendBuf::new(8);
        assert_eq!(s.write(b"0123456789"), 8, "only what fits");
        s.set_start(Seq(u32::MAX - 1));
        assert_eq!(s.end(), Seq(6));
        let mut out = Vec::new();
        assert_eq!(s.copy_out(Seq(0), 3, &mut out), 3);
        assert_eq!(out, b"234");
        s.ack_to(Seq(1));
        assert_eq!((s.start(), s.len(), s.free()), (Seq(1), 5, 3));
        s.ack_to(Seq(0)); // an old ACK changes nothing
        assert_eq!(s.len(), 5);
        out.clear();
        assert_eq!(s.copy_out(Seq(4), 10, &mut out), 2);
        assert_eq!(out, b"67");
    }
}
