//! AF_XDP: frames move between the NIC driver and memory we own, through
//! four rings we share with the kernel. No read(2) or write(2) per frame.
//!
//! - The **UMEM** is one anonymous mapping cut into equal frames. Half of
//!   them receive, half of them send.
//! - **Fill ring** (we produce): addresses of free frames the driver may
//!   receive into. **RX ring** (we consume): descriptors of frames it
//!   filled, with their lengths.
//! - **TX ring** (we produce): descriptors of frames to send.
//!   **Completion ring** (we consume): addresses of frames the driver has
//!   sent, free for reuse.
//!
//! Each ring is a power-of-two array plus a producer and a consumer
//! index, both free-running u32s; only one side writes each index. An
//! XDP program on the interface (code/rnet/xdp/) redirects the frames for
//! our IP address to this socket through an XSKMAP the loader pins in
//! bpffs; `open` puts the socket into that map.
//!
//! The bind asks for zero-copy or copy mode explicitly. With neither flag
//! the kernel tries zero-copy and quietly falls back to copy
//! (Documentation/networking/af_xdp.rst); with one, the bind fails
//! instead, so a measurement can never be of the wrong mode. XDP_OPTIONS
//! then confirms what we got.

use super::Device;
use crate::buf::Tx;
use std::ffi::CString;
use std::fmt;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

// <linux/if_xdp.h> and <linux/socket.h> at v7.0.
const AF_XDP: libc::c_int = 44;
const SOL_XDP: libc::c_int = 283;
const XDP_MMAP_OFFSETS: libc::c_int = 1;
const XDP_RX_RING: libc::c_int = 2;
const XDP_TX_RING: libc::c_int = 3;
const XDP_UMEM_REG: libc::c_int = 4;
const XDP_UMEM_FILL_RING: libc::c_int = 5;
const XDP_UMEM_COMPLETION_RING: libc::c_int = 6;
const XDP_STATISTICS: libc::c_int = 7;
const XDP_OPTIONS: libc::c_int = 8;
const XDP_COPY: u16 = 1 << 1;
const XDP_ZEROCOPY: u16 = 1 << 2;
const XDP_USE_NEED_WAKEUP: u16 = 1 << 3;
const XDP_OPTIONS_ZEROCOPY: u32 = 1;
const XDP_RING_NEED_WAKEUP: u32 = 1;
const XDP_PGOFF_RX_RING: i64 = 0;
const XDP_PGOFF_TX_RING: i64 = 0x8000_0000;
const XDP_UMEM_PGOFF_FILL_RING: i64 = 0x1_0000_0000;
const XDP_UMEM_PGOFF_COMPLETION_RING: i64 = 0x1_8000_0000;
/// What the kernel keeps in front of every received frame in a chunk
/// (XDP_PACKET_HEADROOM), so a frame must fit in the rest.
const KERNEL_HEADROOM: usize = 256;
// <linux/bpf.h>: the two bpf(2) commands we need to join the XSKMAP.
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_OBJ_GET: libc::c_long = 7;
/// sendto(2) calls per flush in copy mode, where the kernel sends at most
/// a batch per call (32 frames at v7.0) and says EAGAIN for the rest.
const KICK_TRIES: u32 = 16;

#[repr(C)]
struct UmemReg {
    addr: u64,
    len: u64,
    chunk_size: u32,
    headroom: u32,
    flags: u32,
    tx_metadata_len: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct RingOffset {
    producer: u64,
    consumer: u64,
    desc: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Default)]
struct MmapOffsets {
    rx: RingOffset,
    tx: RingOffset,
    fr: RingOffset,
    cr: RingOffset,
}

#[repr(C)]
struct SockaddrXdp {
    family: u16,
    flags: u16,
    ifindex: u32,
    queue_id: u32,
    shared_umem_fd: u32,
}

/// One RX or TX descriptor: where the frame is in the UMEM, how long.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Desc {
    addr: u64,
    len: u32,
    options: u32,
}

/// The kernel's own counters for the socket (XDP_STATISTICS).
#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct KernelStats {
    /// Frames dropped for reasons other than the two below.
    pub rx_dropped: u64,
    pub rx_invalid_descs: u64,
    pub tx_invalid_descs: u64,
    /// The RX ring was full: we did not consume fast enough.
    pub rx_ring_full: u64,
    /// The fill ring was empty: the driver had no frame to receive into.
    pub rx_fill_ring_empty_descs: u64,
    pub tx_ring_empty_descs: u64,
}

/// Copy or zero-copy. Never "whatever the driver manages".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XskMode {
    /// The driver receives into and sends from our UMEM (XDP_ZEROCOPY).
    ZeroCopy,
    /// The kernel copies each frame between its buffers and our UMEM
    /// (XDP_COPY); works with generic XDP on any driver.
    Copy,
}

impl fmt::Display for XskMode {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            XskMode::ZeroCopy => "zero-copy",
            XskMode::Copy => "copy",
        })
    }
}

#[derive(Debug, Clone)]
pub struct XskConfig {
    pub iface: String,
    pub queue: u32,
    pub mode: XskMode,
    /// UMEM frames in all, a power of two: half receive, half send. The
    /// fill and TX rings have room for all of them, RX and completion
    /// for half (see `Xsk::open`).
    pub frames: u32,
    /// Bytes per frame: 2048 or 4096 (af_xdp.rst).
    pub frame_size: u32,
    /// Largest IP packet (MTU); a frame is at most `mtu + 14` bytes.
    pub mtu: usize,
    /// The XSKMAP the XDP program redirects through, pinned by
    /// `rnet-xdp attach`. `None`: bind only (nothing will arrive).
    pub xskmap: Option<PathBuf>,
}

impl XskConfig {
    pub fn new(iface: &str, queue: u32, mode: XskMode) -> XskConfig {
        XskConfig {
            iface: iface.to_string(),
            queue,
            mode,
            frames: 4096,
            frame_size: 2048,
            mtu: 1460,
            xskmap: Some(default_xskmap(iface)),
        }
    }
}

/// Where `rnet-xdp attach IFACE ...` pins the XSKMAP.
pub fn default_xskmap(iface: &str) -> PathBuf {
    Path::new("/sys/fs/bpf/rnet").join(iface).join("xsks")
}

/// Our side's counters, next to the kernel's.
#[derive(Debug, Default, Clone, Copy)]
pub struct XskCounters {
    pub rx_frames: u64,
    pub rx_batches: u64,
    /// Descriptors pointing outside the UMEM (never seen; checked anyway).
    pub rx_bad_desc: u64,
    /// Batches that found the driver holding no fill-ring frames at all:
    /// it was starved until we gave these back.
    pub fill_ring_empty_seen: u64,
    /// Frames that had to wait for room in the fill ring.
    pub fill_deferred: u64,
    /// recvfrom(2) calls because the driver set need_wakeup on the fill
    /// ring.
    pub rx_wakeups: u64,
    pub tx_frames: u64,
    /// sendto(2) calls to make the kernel look at the TX ring.
    pub tx_kicks: u64,
    /// ... of which the kernel answered EAGAIN or EBUSY.
    pub tx_kick_again: u64,
    /// ... ENOBUFS or ENETDOWN: frames stay in the ring for next time.
    pub tx_kick_errors: u64,
    /// `alloc` found no free frame or no TX ring slot.
    pub tx_no_frame: u64,
    pub tx_too_big: u64,
    pub completions: u64,
}

/// A mapping we own, unmapped on drop.
#[derive(Debug)]
struct Mapping {
    ptr: *mut u8,
    len: usize,
}

impl Mapping {
    /// Anonymous memory (`fd` None) or a ring of the socket `fd` at the
    /// page offset `pgoff`.
    fn new(fd: Option<RawFd>, len: usize, pgoff: i64) -> io::Result<Mapping> {
        let prot = libc::PROT_READ | libc::PROT_WRITE;
        let (flags, fd) = match fd {
            Some(fd) => (libc::MAP_SHARED | libc::MAP_POPULATE, fd),
            None => (
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
                -1,
            ),
        };
        let null = std::ptr::null_mut();
        // SAFETY: a new mapping at an address the kernel picks, so it
        // cannot overlap memory Rust already uses; we check for failure.
        let p = unsafe { libc::mmap(null, len, prot, flags, fd, pgoff) };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Mapping { ptr: p.cast(), len })
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: ptr and len are what mmap returned, and the owner of
        // the mapping (a Ring or the Rc'd UMEM) is going away with it.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

/// One of the four rings. `head` is our index (the producer index on the
/// fill and TX rings, the consumer index on RX and completion); `other`
/// is our last look at the kernel's, read again only when it is not
/// enough, so most frames cost no access to the shared cache line.
#[derive(Debug)]
struct Ring<T> {
    map: Mapping,
    producer: *const AtomicU32,
    consumer: *const AtomicU32,
    flags: *const AtomicU32,
    desc: *mut T,
    mask: u32,
    head: u32,
    other: u32,
}

impl<T: Copy> Ring<T> {
    fn map(
        fd: RawFd,
        off: &RingOffset,
        pgoff: i64,
        size: u32,
    ) -> io::Result<Ring<T>> {
        let len = off.desc as usize + size as usize * size_of::<T>();
        let map = Mapping::new(Some(fd), len, pgoff)?;
        for o in [off.producer, off.consumer, off.flags] {
            if o % 4 != 0 || o as usize + 4 > off.desc as usize {
                return Err(io::Error::other("XDP_MMAP_OFFSETS: bad offset"));
            }
        }
        let at = |o: u64| map.ptr.wrapping_add(o as usize);
        Ok(Ring {
            producer: at(off.producer).cast(),
            consumer: at(off.consumer).cast(),
            flags: at(off.flags).cast(),
            desc: at(off.desc).cast(),
            mask: size - 1,
            head: 0,
            other: 0,
            map,
        })
    }

    fn index(&self, p: *const AtomicU32) -> &AtomicU32 {
        debug_assert!(p.cast::<u8>() >= self.map.ptr.cast_const());
        // SAFETY: p is one of the three index words, inside our mapping
        // (checked in `map`) and 4-byte aligned; the mapping lives as
        // long as self. The kernel updates it concurrently, which is what
        // AtomicU32 is for.
        unsafe { &*p }
    }

    fn read(&self, i: u32) -> T {
        // SAFETY: the masked index is below the ring size, and the
        // mapping holds that many entries after `desc`.
        unsafe { self.desc.add((i & self.mask) as usize).read() }
    }

    fn write(&mut self, i: u32, v: T) {
        // SAFETY: as in `read`; on a producer ring the slots between
        // the kernel's consumer index and ours are ours to write.
        unsafe { self.desc.add((i & self.mask) as usize).write(v) }
    }

    fn size(&self) -> u32 {
        self.mask + 1
    }

    fn needs_wakeup(&self) -> bool {
        let f = self.index(self.flags).load(Ordering::Relaxed);
        f & XDP_RING_NEED_WAKEUP != 0
    }

    // ---- producer side (fill, TX) ----

    /// Free slots, at least `want` if there are that many. Acquire pairs
    /// with the kernel's release of its consumer index: it is done with
    /// the slots it has passed.
    fn free(&mut self, want: u32) -> u32 {
        let free = self.size() - self.head.wrapping_sub(self.other);
        if free >= want {
            return free;
        }
        self.other = self.index(self.consumer).load(Ordering::Acquire);
        self.size() - self.head.wrapping_sub(self.other)
    }

    /// Entries we produced that the kernel has not taken yet.
    fn unconsumed(&self) -> u32 {
        let c = self.index(self.consumer).load(Ordering::Acquire);
        self.head.wrapping_sub(c)
    }

    /// Makes `n` entries written after `head` visible. Release: the
    /// kernel sees the entries before it sees the index move.
    fn publish(&mut self, n: u32) {
        self.head = self.head.wrapping_add(n);
        self.index(self.producer)
            .store(self.head, Ordering::Release);
    }

    // ---- consumer side (RX, completion) ----

    /// Entries ready to read, at most `max`.
    fn ready(&mut self, max: u32) -> u32 {
        let mut n = self.other.wrapping_sub(self.head);
        if n == 0 {
            self.other = self.index(self.producer).load(Ordering::Acquire);
            n = self.other.wrapping_sub(self.head);
        }
        n.min(max)
    }

    /// Hands `n` read entries back. Release: we have finished reading
    /// them before the kernel may overwrite them.
    fn release(&mut self, n: u32) {
        self.head = self.head.wrapping_add(n);
        self.index(self.consumer)
            .store(self.head, Ordering::Release);
    }
}

/// What both halves need: the socket and the UMEM it registered.
#[derive(Debug)]
struct Shared {
    fd: OwnedFd,
    umem: Mapping,
    frame_size: u32,
}

impl Shared {
    /// Whether `len` bytes at `addr` stay inside one frame of the UMEM.
    fn in_frame(&self, addr: u64, len: usize) -> bool {
        let fs = self.frame_size as u64;
        let end = (addr % fs).checked_add(len as u64);
        (addr as usize) < self.umem.len && end.is_some_and(|e| e <= fs)
    }

    fn chunk(&self, addr: u64) -> u64 {
        addr & !(self.frame_size as u64 - 1)
    }
}

/// The receive half: UMEM frames come in on the RX ring and go back to
/// the driver on the fill ring.
#[derive(Debug)]
pub struct XskRx {
    shared: Rc<Shared>,
    fill: Ring<u64>,
    ring: Ring<Desc>,
    /// Received frames that found no fill-ring slot yet.
    spare: Vec<u64>,
    c: XskCounters,
}

impl XskRx {
    /// Lends up to `budget` received frames to `rx`, with `tx` for the
    /// answers, then gives the frames back to the driver in one batch.
    pub fn recv_with<T>(
        &mut self,
        budget: usize,
        tx: &mut T,
        rx: &mut dyn FnMut(&[u8], &mut T),
    ) -> io::Result<usize> {
        let n = self.ring.ready(u32::try_from(budget).unwrap_or(u32::MAX));
        if n == 0 {
            self.refill();
            return Ok(0);
        }
        if self.fill.unconsumed() == 0 {
            self.c.fill_ring_empty_seen += 1;
        }
        for k in 0..n {
            let d = self.ring.read(self.ring.head.wrapping_add(k));
            let len = d.len as usize;
            if !self.shared.in_frame(d.addr, len) {
                self.c.rx_bad_desc += 1;
                continue;
            }
            let p = self.shared.umem.ptr.wrapping_add(d.addr as usize);
            // SAFETY: in_frame proved addr..addr+len lies in the UMEM;
            // the kernel gave this frame to us on the RX ring and does
            // not touch it until we put it on the fill ring below, after
            // the borrow ends.
            let frame = unsafe { std::slice::from_raw_parts(p, len) };
            rx(frame, tx);
            self.spare.push(self.shared.chunk(d.addr));
        }
        self.ring.release(n);
        self.c.rx_frames += u64::from(n);
        self.c.rx_batches += 1;
        self.refill();
        Ok(n as usize)
    }

    /// Gives the frames we hold back to the driver, as many as the fill
    /// ring has room for now. The kernel consumes through a cached index
    /// and writes the shared consumer index only when it fetches new
    /// entries or finishes a NAPI round (`xskq_cons_release` in
    /// net/xdp/xsk_queue.h), so the ring can look fuller than it is;
    /// what does not fit waits for the next call.
    fn refill(&mut self) {
        if self.spare.is_empty() {
            return;
        }
        let want = u32::try_from(self.spare.len()).unwrap_or(u32::MAX);
        let room = self.fill.free(want).min(want);
        if room < want {
            self.c.fill_deferred += u64::from(want - room);
        }
        for k in 0..room {
            let addr = self.spare.pop().unwrap_or_default();
            self.fill.write(self.fill.head.wrapping_add(k), addr);
        }
        self.fill.publish(room);
        if self.fill.needs_wakeup() {
            self.c.rx_wakeups += 1;
            let fd = self.shared.fd.as_raw_fd();
            let null = std::ptr::null_mut();
            // SAFETY: a zero-length recvfrom with no buffer and no
            // address only tells the driver to look at the fill ring.
            unsafe {
                libc::recvfrom(
                    fd,
                    null,
                    0,
                    libc::MSG_DONTWAIT,
                    null.cast(),
                    null.cast(),
                )
            };
        }
    }
}

/// The transmit half: `alloc` hands out a free UMEM frame and queues its
/// descriptor on the TX ring; `flush` publishes them and reaps the
/// completion ring.
#[derive(Debug)]
pub struct XskTx {
    shared: Rc<Shared>,
    ring: Ring<Desc>,
    comp: Ring<u64>,
    free: Vec<u64>,
    /// Descriptors written after `ring.head`, not yet published.
    pending: u32,
    copy: bool,
    c: XskCounters,
}

impl XskTx {
    /// Frames the driver has finished sending go back on the free list.
    fn reap(&mut self) {
        let n = self.comp.ready(u32::MAX);
        for k in 0..n {
            let addr = self.comp.read(self.comp.head.wrapping_add(k));
            if self.shared.in_frame(addr, 0) {
                self.free.push(self.shared.chunk(addr));
            }
        }
        self.comp.release(n);
        self.c.completions += u64::from(n);
    }

    /// Publishes the queued descriptors, wakes the kernel if it asked,
    /// and reaps completions. Returns how many were published.
    pub fn flush(&mut self) -> io::Result<usize> {
        let n = self.pending;
        if n > 0 {
            self.ring.publish(n);
            self.pending = 0;
            self.c.tx_frames += u64::from(n);
        }
        if self.ring.needs_wakeup() && self.ring.unconsumed() > 0 {
            self.kick()?;
        }
        self.reap();
        Ok(n as usize)
    }

    fn kick(&mut self) -> io::Result<()> {
        let fd = self.shared.fd.as_raw_fd();
        for _ in 0..KICK_TRIES {
            self.c.tx_kicks += 1;
            let null = std::ptr::null();
            // SAFETY: no data and no address: this sendto only makes the
            // kernel process the TX ring.
            let rc = unsafe {
                libc::sendto(fd, null, 0, libc::MSG_DONTWAIT, null.cast(), 0)
            };
            if rc >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                // Copy mode sends a batch per call: go on while frames
                // are left. Zero-copy only schedules the driver.
                Some(libc::EAGAIN) | Some(libc::EBUSY) => {
                    self.c.tx_kick_again += 1;
                    if !self.copy || self.ring.unconsumed() == 0 {
                        return Ok(());
                    }
                }
                Some(libc::ENOBUFS) | Some(libc::ENETDOWN) => {
                    self.c.tx_kick_errors += 1;
                    return Ok(());
                }
                Some(libc::EINTR) => {}
                _ => return Err(e),
            }
        }
        Ok(())
    }
}

impl Tx for XskTx {
    /// Frames `alloc` can still hand out: our free list plus what the
    /// completion ring holds for us, and no more than the TX ring has
    /// slots for. Without this TCP would see unlimited room, and a burst
    /// bigger than the free frames would be dropped in `alloc`.
    fn room(&self) -> usize {
        let comp = &self.comp;
        let p = comp.index(comp.producer).load(Ordering::Acquire);
        let frames = self.free.len() + p.wrapping_sub(comp.head) as usize;
        let ring = &self.ring;
        let c = ring.index(ring.consumer).load(Ordering::Acquire);
        let used = ring.head.wrapping_add(self.pending).wrapping_sub(c);
        frames.min(ring.size().saturating_sub(used) as usize)
    }

    fn alloc(&mut self, len: usize) -> Option<&mut [u8]> {
        if len > self.shared.frame_size as usize - KERNEL_HEADROOM {
            self.c.tx_too_big += 1;
            return None;
        }
        if self.free.is_empty() {
            self.reap();
        }
        let want = self.pending + 1;
        if self.free.is_empty() || self.ring.free(want) < want {
            self.c.tx_no_frame += 1;
            return None;
        }
        let addr = self.free.pop()?;
        let d = Desc {
            addr,
            len: len as u32,
            options: 0,
        };
        self.ring
            .write(self.ring.head.wrapping_add(self.pending), d);
        self.pending += 1;
        let p = self.shared.umem.ptr.wrapping_add(addr as usize);
        // SAFETY: addr is a frame start from our free list, inside the
        // UMEM, and len fits in a frame; the frame is ours (not in any
        // ring the kernel reads) until flush publishes it, and the
        // returned borrow of self ends before that.
        let f = unsafe { std::slice::from_raw_parts_mut(p, len) };
        // Zeroed, as the Tx contract says: a frame never carries an old
        // frame's bytes.
        f.fill(0);
        Some(f)
    }
}

/// An AF_XDP socket on one queue of one interface, with its UMEM.
#[derive(Debug)]
pub struct Xsk {
    rx: XskRx,
    tx: XskTx,
    cfg: XskConfig,
    max_frame: usize,
    zero_copy: bool,
}

fn os_err(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

fn setopt<T>(
    fd: RawFd,
    name: libc::c_int,
    v: &T,
    what: &str,
) -> io::Result<()> {
    let len = size_of::<T>() as libc::socklen_t;
    let p = (v as *const T).cast();
    // SAFETY: p points to a live T of len bytes; the kernel only reads.
    let rc = unsafe { libc::setsockopt(fd, SOL_XDP, name, p, len) };
    if rc < 0 { Err(os_err(what)) } else { Ok(()) }
}

fn getopt<T: Default>(fd: RawFd, name: libc::c_int) -> io::Result<T> {
    let mut v = T::default();
    let mut len = size_of::<T>() as libc::socklen_t;
    let p = (&mut v as *mut T).cast();
    // SAFETY: p points to a live, writable T and len says its size; the
    // kernel writes at most len bytes of plain integers.
    let rc = unsafe { libc::getsockopt(fd, SOL_XDP, name, p, &mut len) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(v)
    }
}

/// bpf(2) with an attribute struct `a` (the kernel zero-extends it).
fn bpf<A>(cmd: libc::c_long, a: &A) -> io::Result<libc::c_long> {
    let size = size_of::<A>() as libc::c_uint;
    // SAFETY: a points to a live, initialised A of `size` bytes; the two
    // commands we use only read it.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, a as *const A, size) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Puts our socket into slot `queue` of the XSKMAP pinned at `path`.
fn join_xskmap(path: &Path, queue: u32, sock: RawFd) -> io::Result<()> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    #[repr(C)]
    struct ObjGet {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
    }
    let get = ObjGet {
        pathname: name.as_ptr() as u64,
        bpf_fd: 0,
        file_flags: 0,
    };
    let fd = bpf(BPF_OBJ_GET, &get).map_err(|e| {
        let hint = "load the XDP program first: rnet-xdp attach IFACE IP";
        io::Error::new(e.kind(), format!("{}: {e}; {hint}", path.display()))
    })?;
    // SAFETY: BPF_OBJ_GET returned a new fd that nobody else owns.
    let map = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    #[repr(C)]
    struct Elem {
        map_fd: u32,
        pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    let (key, value) = (queue, sock as u32);
    let upd = Elem {
        map_fd: map.as_raw_fd() as u32,
        pad: 0,
        key: &key as *const u32 as u64,
        value: &value as *const u32 as u64,
        flags: 0, // BPF_ANY
    };
    bpf(BPF_MAP_UPDATE_ELEM, &upd)
        .map(|_| ())
        .map_err(|e| io::Error::new(e.kind(), format!("XSKMAP update: {e}")))
}

fn bind_hint(e: &io::Error, mode: XskMode) -> &'static str {
    match (e.raw_os_error(), mode) {
        (Some(libc::EINVAL), XskMode::ZeroCopy) => {
            " (the driver refused zero-copy; virtio_net on Google Cloud \
             does, gve needs rx = tx queues <= half the maximum: \
             ethtool -L IFACE rx 1 tx 1; or use :copy)"
        }
        (Some(libc::EOPNOTSUPP), XskMode::ZeroCopy) => {
            " (the driver has no AF_XDP zero-copy; use :copy)"
        }
        (Some(libc::EBUSY), _) => " (another AF_XDP socket has this queue)",
        (Some(libc::EPERM), _) => " (AF_XDP needs root or CAP_NET_RAW)",
        _ => "",
    }
}

impl Xsk {
    pub fn open(cfg: &XskConfig) -> io::Result<Xsk> {
        let bad = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
        let fs = cfg.frame_size;
        if fs != 2048 && fs != 4096 {
            return Err(bad(format!("frame size {fs}: 2048 or 4096")));
        }
        if !cfg.frames.is_power_of_two() || cfg.frames < 2 {
            return Err(bad(format!("{} frames: a power of two", cfg.frames)));
        }
        let max_frame = cfg.mtu + crate::eth::HEADER_LEN;
        if max_frame > fs as usize - KERNEL_HEADROOM {
            return Err(bad(format!("MTU {} does not fit {fs}", cfg.mtu)));
        }
        let iface = &cfg.iface;
        if iface.is_empty() || iface.contains('/') {
            return Err(bad(format!("bad interface name {iface:?}")));
        }
        let ifindex: u32 =
            std::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
                .map_err(|e| io::Error::new(e.kind(), format!("{iface}: {e}")))?
                .trim()
                .parse()
                .map_err(|_| bad(format!("{iface}: no ifindex")))?;

        let ty = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
        // SAFETY: plain socket(2); we check the result before using it.
        let raw = unsafe { libc::socket(AF_XDP, ty, 0) };
        if raw < 0 {
            return Err(os_err("socket(AF_XDP)"));
        }
        // SAFETY: raw is a new fd that nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let s = fd.as_raw_fd();

        // We produce on the fill and TX rings, and the kernel publishes
        // its consumer index on them late (see `XskRx::refill`), so they
        // get room for twice the frames they carry. RX and completion
        // only ever hold their half.
        let (half, all) = (cfg.frames / 2, cfg.frames);
        let umem = Mapping::new(None, cfg.frames as usize * fs as usize, 0)?;
        let reg = UmemReg {
            addr: umem.ptr as u64,
            len: umem.len as u64,
            chunk_size: fs,
            headroom: 0,
            flags: 0,
            tx_metadata_len: 0,
        };
        setopt(s, XDP_UMEM_REG, &reg, "XDP_UMEM_REG")?;
        setopt(s, XDP_UMEM_FILL_RING, &all, "XDP_UMEM_FILL_RING")?;
        setopt(
            s,
            XDP_UMEM_COMPLETION_RING,
            &half,
            "XDP_UMEM_COMPLETION_RING",
        )?;
        setopt(s, XDP_RX_RING, &half, "XDP_RX_RING")?;
        setopt(s, XDP_TX_RING, &all, "XDP_TX_RING")?;
        let off: MmapOffsets = getopt(s, XDP_MMAP_OFFSETS)?;
        let mut fill = Ring::map(s, &off.fr, XDP_UMEM_PGOFF_FILL_RING, all)?;
        let comp = Ring::map(s, &off.cr, XDP_UMEM_PGOFF_COMPLETION_RING, half)?;
        let rx_ring = Ring::map(s, &off.rx, XDP_PGOFF_RX_RING, half)?;
        let tx_ring = Ring::map(s, &off.tx, XDP_PGOFF_TX_RING, all)?;

        // Frames 0..half receive: all of them go to the driver now.
        // Frames half..frames send: they start on our free list.
        for i in 0..half {
            fill.write(i, u64::from(i) * u64::from(fs));
        }
        fill.publish(half);
        let free = (half..cfg.frames).map(|i| u64::from(i) * u64::from(fs));

        let mode_flag = match cfg.mode {
            XskMode::ZeroCopy => XDP_ZEROCOPY,
            XskMode::Copy => XDP_COPY,
        };
        let sa = SockaddrXdp {
            family: AF_XDP as u16,
            flags: mode_flag | XDP_USE_NEED_WAKEUP,
            ifindex,
            queue_id: cfg.queue,
            shared_umem_fd: 0,
        };
        let sa_len = size_of::<SockaddrXdp>() as libc::socklen_t;
        let sa_ptr = (&sa as *const SockaddrXdp).cast();
        // SAFETY: sa is a valid sockaddr_xdp of sa_len bytes.
        if unsafe { libc::bind(s, sa_ptr, sa_len) } < 0 {
            let e = io::Error::last_os_error();
            let hint = bind_hint(&e, cfg.mode);
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "bind {iface} queue {} {}: {e}{hint}",
                    cfg.queue, cfg.mode
                ),
            ));
        }
        let opts: u32 = getopt(s, XDP_OPTIONS)?;
        let zero_copy = opts & XDP_OPTIONS_ZEROCOPY != 0;
        if zero_copy != (cfg.mode == XskMode::ZeroCopy) {
            return Err(io::Error::other(format!(
                "asked for {}, XDP_OPTIONS says {opts:#x}",
                cfg.mode
            )));
        }
        if let Some(path) = &cfg.xskmap {
            join_xskmap(path, cfg.queue, s)?;
        }
        let shared = Rc::new(Shared {
            fd,
            umem,
            frame_size: fs,
        });
        Ok(Xsk {
            rx: XskRx {
                shared: shared.clone(),
                fill,
                ring: rx_ring,
                spare: Vec::with_capacity(half as usize),
                c: XskCounters::default(),
            },
            tx: XskTx {
                shared,
                ring: tx_ring,
                comp,
                free: free.collect(),
                pending: 0,
                copy: !zero_copy,
                c: XskCounters::default(),
            },
            cfg: cfg.clone(),
            max_frame,
            zero_copy,
        })
    }

    pub fn is_zero_copy(&self) -> bool {
        self.zero_copy
    }

    /// One line for the log: what we asked for and what we got.
    pub fn describe(&self) -> String {
        let c = &self.cfg;
        format!(
            "xsk: {} queue {}, {} (XDP_OPTIONS zero-copy: {}), {} frames \
             of {} bytes, fill/TX rings {}, RX/completion {}, need_wakeup",
            c.iface,
            c.queue,
            c.mode,
            if self.zero_copy { "yes" } else { "no" },
            c.frames,
            c.frame_size,
            self.rx.fill.size(),
            self.rx.ring.size()
        )
    }

    /// Splits the socket into its halves (for `dev::NetDev`).
    pub fn into_parts(self) -> (XskRx, XskTx) {
        (self.rx, self.tx)
    }
}

/// Our counters, the kernel's, and where the frames are now.
pub fn report(rx: &XskRx, tx: &XskTx) -> Vec<(&'static str, u64)> {
    let (r, t) = (&rx.c, &tx.c);
    let k: KernelStats =
        getopt(rx.shared.fd.as_raw_fd(), XDP_STATISTICS).unwrap_or_default();
    vec![
        ("rx_frames", r.rx_frames),
        ("rx_batches", r.rx_batches),
        ("rx_bad_desc", r.rx_bad_desc),
        ("fill_ring_empty_seen", r.fill_ring_empty_seen),
        ("fill_deferred", r.fill_deferred),
        ("rx_wakeups", r.rx_wakeups),
        ("tx_frames", t.tx_frames),
        ("tx_kicks", t.tx_kicks),
        ("tx_kick_again", t.tx_kick_again),
        ("tx_kick_errors", t.tx_kick_errors),
        ("tx_no_frame", t.tx_no_frame),
        ("tx_too_big", t.tx_too_big),
        ("completions", t.completions),
        ("fill_ring_now", u64::from(rx.fill.unconsumed())),
        ("tx_free_frames_now", tx.free.len() as u64),
        ("k_rx_dropped", k.rx_dropped),
        ("k_rx_invalid_descs", k.rx_invalid_descs),
        ("k_tx_invalid_descs", k.tx_invalid_descs),
        ("k_rx_ring_full", k.rx_ring_full),
        ("k_rx_fill_ring_empty_descs", k.rx_fill_ring_empty_descs),
        ("k_tx_ring_empty_descs", k.tx_ring_empty_descs),
    ]
}

impl AsRawFd for Xsk {
    fn as_raw_fd(&self) -> RawFd {
        self.rx.shared.fd.as_raw_fd()
    }
}

impl AsRawFd for XskRx {
    fn as_raw_fd(&self) -> RawFd {
        self.shared.fd.as_raw_fd()
    }
}

impl Device for Xsk {
    type Tx = XskTx;

    fn max_frame(&self) -> usize {
        self.max_frame
    }

    fn recv(
        &mut self,
        budget: usize,
        rx: &mut dyn FnMut(&[u8], &mut XskTx),
    ) -> io::Result<usize> {
        self.rx.recv_with(budget, &mut self.tx, rx)
    }

    fn tx(&mut self) -> &mut XskTx {
        &mut self.tx
    }

    fn flush(&mut self) -> io::Result<usize> {
        self.tx.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The structs the kernel reads must have its sizes (if_xdp.h).
    #[test]
    fn abi_sizes() {
        assert_eq!(size_of::<UmemReg>(), 32);
        assert_eq!(size_of::<RingOffset>(), 32);
        assert_eq!(size_of::<MmapOffsets>(), 128);
        assert_eq!(size_of::<SockaddrXdp>(), 16);
        assert_eq!(size_of::<Desc>(), 16);
        assert_eq!(size_of::<KernelStats>(), 48);
    }

    #[test]
    fn bad_configs_fail_before_any_syscall() {
        let mut c = XskConfig::new("lo", 0, XskMode::Copy);
        c.frame_size = 1000;
        assert!(Xsk::open(&c).is_err());
        let mut c = XskConfig::new("lo", 0, XskMode::Copy);
        c.frames = 3000;
        assert!(Xsk::open(&c).is_err());
        let mut c = XskConfig::new("lo", 0, XskMode::Copy);
        c.mtu = 1900;
        assert!(Xsk::open(&c).is_err());
        let c = XskConfig::new("../x", 0, XskMode::Copy);
        assert!(Xsk::open(&c).is_err());
    }
}
