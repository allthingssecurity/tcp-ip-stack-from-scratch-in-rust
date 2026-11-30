// Probe items 3-5: load the `steer` XDP program with Aya, bind an AF_XDP
// socket to one receive queue in zero-copy or copy mode, and print the
// frames for TARGET that land in our UMEM. With XDPMODE none it only binds
// (to ask the driver whether the bind mode works at all).
// Usage: xsk IFACE QUEUE TARGET zc|copy native|skb|none SECONDS [FRAME]
use aya::{
    maps::{Array, XskMap},
    programs::{Xdp, XdpMode},
    Ebpf,
};
use std::error::Error;
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

// From <linux/if_xdp.h> and <linux/socket.h>.
const AF_XDP: i32 = 44;
const SOL_XDP: i32 = 283;
const XDP_MMAP_OFFSETS: i32 = 1;
const XDP_RX_RING: i32 = 2;
const XDP_TX_RING: i32 = 3;
const XDP_UMEM_REG: i32 = 4;
const XDP_UMEM_FILL_RING: i32 = 5;
const XDP_UMEM_COMPLETION_RING: i32 = 6;
const XDP_STATISTICS: i32 = 7;
const XDP_OPTIONS: i32 = 8;
const XDP_COPY: u16 = 1 << 1;
const XDP_ZEROCOPY: u16 = 1 << 2;
const XDP_USE_NEED_WAKEUP: u16 = 1 << 3;
const XDP_OPTIONS_ZEROCOPY: u32 = 1;
const XDP_PGOFF_RX_RING: i64 = 0;
const XDP_UMEM_PGOFF_FILL_RING: i64 = 0x1_0000_0000;

const NFRAMES: u32 = 2048; // UMEM frames, also the size of every ring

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
#[derive(Default, Debug)]
struct RingOffset {
    producer: u64,
    consumer: u64,
    desc: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Default, Debug)]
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

#[repr(C)]
#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    options: u32,
}

#[repr(C)]
#[derive(Default, Debug)]
struct Stats {
    rx_dropped: u64,
    rx_invalid_descs: u64,
    tx_invalid_descs: u64,
    rx_ring_full: u64,
    rx_fill_ring_empty_descs: u64,
    tx_ring_empty_descs: u64,
}

/// A ring shared with the kernel: two indexes and an array of entries.
struct Ring {
    producer: &'static AtomicU32,
    consumer: &'static AtomicU32,
    desc: *mut u8,
}

fn check(rc: i32, what: &str) -> io::Result<()> {
    if rc < 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("{what}: {e}")));
    }
    Ok(())
}

fn setopt<T>(fd: RawFd, name: i32, val: &T, what: &str) -> io::Result<()> {
    let len = size_of::<T>() as libc::socklen_t;
    // SAFETY: val points to a live T of len bytes.
    let rc = unsafe {
        libc::setsockopt(fd, SOL_XDP, name, val as *const T as *const _, len)
    };
    check(rc, what)
}

fn getopt<T: Default>(fd: RawFd, name: i32, what: &str) -> io::Result<T> {
    let mut val = T::default();
    let mut len = size_of::<T>() as libc::socklen_t;
    // SAFETY: val is a live T and len says how big it is.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_XDP,
            name,
            &mut val as *mut T as *mut _,
            &mut len,
        )
    };
    check(rc, what).map(|_| val)
}

fn map_ring(
    fd: RawFd,
    off: &RingOffset,
    pgoff: i64,
    elem: usize,
) -> io::Result<Ring> {
    let len = off.desc as usize + NFRAMES as usize * elem;
    // SAFETY: a fresh shared mapping of the kernel's ring; we never unmap it.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            fd,
            pgoff,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    let base = p as *mut u8;
    // SAFETY: the kernel placed both indexes at these offsets in the
    // mapping, 4-byte aligned, and the mapping lives as long as the process.
    unsafe {
        Ok(Ring {
            producer: &*(base.add(off.producer as usize) as *const AtomicU32),
            consumer: &*(base.add(off.consumer as usize) as *const AtomicU32),
            desc: base.add(off.desc as usize),
        })
    }
}

fn describe(f: &[u8]) -> String {
    if f.len() < 34 || f[12..14] != [0x08, 0x00] {
        return format!("type {:02x}{:02x}", f[12], f[13]);
    }
    let src = Ipv4Addr::new(f[26], f[27], f[28], f[29]);
    let dst = Ipv4Addr::new(f[30], f[31], f[32], f[33]);
    let l4 = 14 + (f[14] & 0x0f) as usize * 4;
    let port = |o: usize| u16::from_be_bytes([f[o], f[o + 1]]);
    match f[23] {
        1 if f.len() > l4 => format!("{src} > {dst} ICMP type {}", f[l4]),
        6 if f.len() >= l4 + 14 => format!(
            "{src}:{} > {dst}:{} TCP flags {:#04x}",
            port(l4),
            port(l4 + 2),
            f[l4 + 13]
        ),
        17 if f.len() >= l4 + 4 => {
            format!("{src}:{} > {dst}:{} UDP", port(l4), port(l4 + 2))
        }
        p => format!("{src} > {dst} proto {p}"),
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 7 {
        return Err("usage: xsk IFACE QUEUE TARGET zc|copy \
                    native|skb|none SECONDS [FRAME]"
            .into());
    }
    let iface = CString::new(a[1].as_str())?;
    let queue: u32 = a[2].parse()?;
    let target: Ipv4Addr = a[3].parse()?;
    let bind_mode = match a[4].as_str() {
        "zc" => XDP_ZEROCOPY,
        "copy" => XDP_COPY,
        m => return Err(format!("unknown bind mode {m}").into()),
    };
    let secs: u64 = a[6].parse()?;
    let frame: u32 = a.get(7).map_or(Ok(4096), |s| s.parse())?;
    // SAFETY: iface is a NUL-terminated string.
    let ifindex = unsafe { libc::if_nametoindex(iface.as_ptr()) };
    if ifindex == 0 {
        return Err(format!("no interface {}", a[1]).into());
    }

    let mut ebpf = None;
    if a[5] != "none" {
        let mode = if a[5] == "skb" {
            XdpMode::Skb
        } else {
            XdpMode::Driver
        };
        // XSK_OBJ=file loads another object with the same program and map
        // names instead (the C twin, ../xdp-c/steer.o).
        let mut e = match std::env::var("XSK_OBJ") {
            Ok(path) => Ebpf::load_file(path)?,
            Err(_) => Ebpf::load(aya::include_bytes_aligned!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../target-ebpf/bpfel-unknown-none/release/xsk-steer"
            )))?,
        };
        let mut t: Array<_, u32> =
            Array::try_from(e.map_mut("TARGET").unwrap())?;
        t.set(0, u32::from(target).to_be(), 0)?;
        let prog: &mut Xdp = e.program_mut("steer").unwrap().try_into()?;
        prog.load()?;
        prog.attach_to_if_index(ifindex, mode).map_err(|err| {
            format!("attach {} in {} mode: {err:?}", a[1], a[5])
        })?;
        println!(
            "steer attached to {} in {} mode, target {target}",
            a[1], a[5]
        );
        ebpf = Some(e);
    }

    // SAFETY: plain socket(2) call; the fd is owned from here on.
    let raw = unsafe { libc::socket(AF_XDP, libc::SOCK_RAW, 0) };
    check(raw, "socket(AF_XDP)")?;
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd = sock.as_raw_fd();

    let umem_len = NFRAMES as usize * frame as usize;
    // SAFETY: a fresh private anonymous mapping, kept for the process.
    let umem = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            umem_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
            -1,
            0,
        )
    };
    if umem == libc::MAP_FAILED {
        return Err(io::Error::last_os_error().into());
    }
    let reg = UmemReg {
        addr: umem as u64,
        len: umem_len as u64,
        chunk_size: frame,
        headroom: 0,
        flags: 0,
        tx_metadata_len: 0,
    };
    setopt(fd, XDP_UMEM_REG, &reg, "XDP_UMEM_REG")?;
    setopt(fd, XDP_UMEM_FILL_RING, &NFRAMES, "XDP_UMEM_FILL_RING")?;
    setopt(
        fd,
        XDP_UMEM_COMPLETION_RING,
        &NFRAMES,
        "XDP_UMEM_COMPLETION_RING",
    )?;
    setopt(fd, XDP_RX_RING, &NFRAMES, "XDP_RX_RING")?;
    setopt(fd, XDP_TX_RING, &NFRAMES, "XDP_TX_RING")?;
    let off: MmapOffsets = getopt(fd, XDP_MMAP_OFFSETS, "XDP_MMAP_OFFSETS")?;
    let fill = map_ring(fd, &off.fr, XDP_UMEM_PGOFF_FILL_RING, 8)?;
    let rx = map_ring(fd, &off.rx, XDP_PGOFF_RX_RING, size_of::<Desc>())?;

    // Hand the kernel every frame of the UMEM to receive into.
    for i in 0..NFRAMES {
        // SAFETY: i < NFRAMES, the fill ring has NFRAMES u64 entries.
        unsafe {
            *(fill.desc as *mut u64).add(i as usize) = (i * frame) as u64
        };
    }
    fill.producer.store(NFRAMES, Ordering::Release);

    let sa = SockaddrXdp {
        family: AF_XDP as u16,
        flags: bind_mode | XDP_USE_NEED_WAKEUP,
        ifindex,
        queue_id: queue,
        shared_umem_fd: 0,
    };
    let len = size_of::<SockaddrXdp>() as libc::socklen_t;
    // SAFETY: sa is a valid sockaddr_xdp of len bytes.
    let rc = unsafe {
        libc::bind(fd, &sa as *const _ as *const libc::sockaddr, len)
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        println!(
            "bind {} queue {queue} {} frame {frame}: FAILED: {e} (errno {})",
            a[1],
            a[4],
            e.raw_os_error().unwrap_or(0)
        );
        std::process::exit(1);
    }
    let opts: u32 = getopt(fd, XDP_OPTIONS, "XDP_OPTIONS")?;
    println!(
        "bind {} queue {queue} {} frame {frame}: ok, zero-copy {}",
        a[1],
        a[4],
        if opts & XDP_OPTIONS_ZEROCOPY != 0 {
            "yes"
        } else {
            "no"
        }
    );

    if let Some(e) = ebpf.as_mut() {
        let mut xsks = XskMap::try_from(e.map_mut("XSKS").unwrap())?;
        xsks.set(queue, fd, 0)?;
    }

    let rx_desc = rx.desc as *const Desc;
    let fill_desc = fill.desc as *mut u64;
    let mask = NFRAMES - 1;
    let (mut cons, mut fprod, mut n) = (0u32, NFRAMES, 0u64);
    let start = Instant::now();
    let end = start + Duration::from_secs(secs);
    while Instant::now() < end {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        unsafe { libc::poll(&mut pfd, 1, 200) };
        let prod = rx.producer.load(Ordering::Acquire);
        while cons != prod {
            // SAFETY: entries between consumer and producer are ours to read.
            let d = unsafe { *rx_desc.add((cons & mask) as usize) };
            // SAFETY: the kernel only hands out addresses inside the UMEM.
            let f = unsafe {
                std::slice::from_raw_parts(
                    (umem as *const u8).add(d.addr as usize),
                    d.len as usize,
                )
            };
            n += 1;
            if n <= 20 {
                let t = start.elapsed().as_secs_f64();
                println!("{t:8.3} rx {:4} bytes  {}", d.len, describe(f));
            }
            // SAFETY: we own d.addr again; give it back to the fill ring.
            unsafe { *fill_desc.add((fprod & mask) as usize) = d.addr };
            fprod = fprod.wrapping_add(1);
            cons = cons.wrapping_add(1);
        }
        rx.consumer.store(cons, Ordering::Release);
        fill.producer.store(fprod, Ordering::Release);
    }
    let st: Stats = getopt(fd, XDP_STATISTICS, "XDP_STATISTICS")?;
    println!("received {n} frames in {secs} s; {st:?}");
    Ok(())
}
