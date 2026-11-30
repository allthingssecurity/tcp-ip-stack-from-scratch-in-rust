//! Where outgoing frames go. The stack never owns a device: it asks a
//! [`Tx`] for a buffer, writes a whole frame into it, and moves on. The
//! TAP device and the simulator use a [`FrameQueue`]; chapter 14's AF_XDP
//! device implements `Tx` on frames of its UMEM, so the stack writes
//! straight into memory the NIC reads.

/// A place to write outgoing frames.
pub trait Tx {
    /// Reserves one frame of exactly `len` bytes, all zero, for the
    /// caller to fill. The frame is sent as it stands when the device is
    /// next flushed. `None` means no room: the caller drops the frame.
    fn alloc(&mut self, len: usize) -> Option<&mut [u8]>;

    /// Frames that can still be allocated before the next flush. TCP
    /// stops making segments when none can, so that a burst waits in the
    /// socket instead of being dropped here (chapter 11).
    fn room(&self) -> usize {
        usize::MAX
    }
}

/// A ring of preallocated frame buffers. Allocation never touches the
/// heap after `new`.
#[derive(Debug)]
pub struct FrameQueue {
    bufs: Vec<Box<[u8]>>,
    lens: Vec<usize>,
    head: usize,
    count: usize,
}

impl FrameQueue {
    /// `slots` frames of at most `max_frame` bytes each.
    pub fn new(slots: usize, max_frame: usize) -> FrameQueue {
        FrameQueue {
            bufs: (0..slots)
                .map(|_| vec![0u8; max_frame].into_boxed_slice())
                .collect(),
            lens: vec![0; slots],
            head: 0,
            count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn capacity(&self) -> usize {
        self.bufs.len()
    }

    /// The oldest queued frame.
    pub fn front(&self) -> Option<&[u8]> {
        if self.count == 0 {
            return None;
        }
        Some(&self.bufs[self.head][..self.lens[self.head]])
    }

    /// Drops the oldest queued frame (after the device has sent it).
    pub fn pop_front(&mut self) {
        if self.count > 0 {
            self.head = (self.head + 1) % self.bufs.len();
            self.count -= 1;
        }
    }

    /// Removes the oldest frame and returns a copy of it (tests, the
    /// simulator).
    pub fn pop_vec(&mut self) -> Option<Vec<u8>> {
        let v = self.front()?.to_vec();
        self.pop_front();
        Some(v)
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.count = 0;
    }
}

impl Tx for FrameQueue {
    fn room(&self) -> usize {
        self.bufs.len() - self.count
    }

    fn alloc(&mut self, len: usize) -> Option<&mut [u8]> {
        let cap = self.bufs.len();
        if self.count == cap || cap == 0 {
            return None;
        }
        let i = (self.head + self.count) % cap;
        let buf = self.bufs[i].get_mut(..len)?;
        // Zeroed, so padding and any byte a writer skips cannot leak an
        // older frame's contents onto the wire.
        buf.fill(0);
        self.lens[i] = len;
        self.count += 1;
        Some(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_order_and_limits() {
        let mut q = FrameQueue::new(2, 64);
        q.alloc(3).unwrap().copy_from_slice(&[1, 2, 3]);
        q.alloc(1).unwrap()[0] = 9;
        assert!(q.alloc(1).is_none(), "full");
        assert_eq!(q.front(), Some(&[1u8, 2, 3][..]));
        q.pop_front();
        assert!(q.alloc(65).is_none(), "too big for a slot");
        assert_eq!(q.alloc(2).unwrap(), &[0, 0], "zeroed");
        assert_eq!(q.pop_vec(), Some(vec![9]));
        assert_eq!(q.len(), 1);
        q.clear();
        assert!(q.is_empty() && q.front().is_none());
    }
}
