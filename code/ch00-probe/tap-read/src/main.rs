// Attaches to an existing TAP device and prints the frames the kernel
// sends to it. Create the device once, owned by you, so this program needs
// no root:  sudo ip tuntap add dev tap0 mode tap user $USER
// Usage: tap-read [IFNAME] [COUNT]
use std::fs::OpenOptions;
use std::io::{Error, Read};
use std::os::fd::AsRawFd;

// From <linux/if_tun.h>. IFF_NO_PI: frames arrive without the 4-byte
// packet-information header, so byte 0 is the destination MAC.
const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca; // _IOW('T', 202, int)

fn mac(b: &[u8]) -> String {
    let h: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    h.join(":")
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let name = args.get(1).map_or("tap0", String::as_str);
    let count: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(5);

    let mut tap = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    // SAFETY: ifreq is plain data, so all zero bytes is a valid value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    let max = libc::IFNAMSIZ - 1; // keep the terminating NUL
    for (d, s) in req.ifr_name.iter_mut().zip(name.bytes().take(max)) {
        *d = s as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = IFF_TAP | IFF_NO_PI;
    // SAFETY: the fd is open and req lives until ioctl returns.
    let rc = unsafe { libc::ioctl(tap.as_raw_fd(), TUNSETIFF as _, &mut req) };
    if rc < 0 {
        return Err(Error::last_os_error());
    }
    println!("attached to {name}");

    let mut buf = [0u8; 2048];
    for _ in 0..count {
        let n = tap.read(&mut buf)?; // one read() returns one whole frame
        let f = &buf[..n];
        let ty = u16::from_be_bytes([f[12], f[13]]);
        let (dst, src) = (mac(&f[..6]), mac(&f[6..12]));
        print!("{n:4} bytes {src} > {dst} type {ty:#06x}");
        if ty == 0x0806 && n >= 42 {
            let ip = |o: usize| {
                format!("{}.{}.{}.{}", f[o], f[o + 1], f[o + 2], f[o + 3])
            };
            let op = u16::from_be_bytes([f[20], f[21]]);
            print!("  ARP op {op}: who has {}? tell {}", ip(38), ip(28));
        }
        println!();
        let head: Vec<String> =
            f.iter().take(42).map(|x| format!("{x:02x}")).collect();
        println!("     {}", head.join(" "));
    }
    Ok(())
}
