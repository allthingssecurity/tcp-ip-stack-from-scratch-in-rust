//! Receive-side scaling (RSS): how a NIC with several receive queues
//! picks the queue for a frame, and the one thing rnet does with it.
//!
//! The NIC hashes the frame's addresses and ports with the Toeplitz
//! function and a secret key, takes the low bits of the hash as an index
//! into its indirection table, and the entry there is the queue. Every
//! frame of a flow has the same 4-tuple, so the whole flow lands on one
//! queue, and so on one rnet stack (chapter 15). For connections the
//! peer opens, that is all we need. For connections we open, the local
//! port is ours to choose: with the key and the table, we choose one
//! whose replies hash to our own queue (`RssPorts`), as F-Stack and
//! Seastar do.
//!
//! The key and table come from the driver with the ethtool ioctl
//! (ETHTOOL_GRSSH, what `ethtool -x` shows). Not every driver tells:
//! gve shows them for its DQO queue format (C3 VMs) and refuses for GQI
//! (N2 VMs) at v7.0.

use std::io;
use std::net::SocketAddrV4;

/// The Toeplitz hash of `input` with `key` (Microsoft's RSS
/// specification, "Verifying the RSS Hash Calculation"): for every bit
/// set in the input, counted from the most significant bit of the first
/// byte, XOR in the 32 bits of the key that start at the same bit
/// position. The key must be at least 4 bytes longer than the input;
/// missing key bytes count as zero.
pub fn toeplitz(key: &[u8], input: &[u8]) -> u32 {
    let byte = |i: usize| u64::from(key.get(i).copied().unwrap_or(0));
    // The key bits from 8*j on, 64 of them: the top 32 are the window
    // for the next input bit.
    let mut window = (0..8).fold(0u64, |w, i| (w << 8) | byte(i));
    let mut hash = 0u32;
    for (j, &b) in input.iter().enumerate() {
        for bit in 0..8 {
            if b & (0x80 >> bit) != 0 {
                hash ^= (window >> 32) as u32;
            }
            window <<= 1;
        }
        window |= byte(j + 8);
    }
    hash
}

/// A NIC's RSS settings: the key and the indirection table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rss {
    pub key: Vec<u8>,
    pub table: Vec<u32>,
}

impl Rss {
    /// The hash a TCP or UDP frame from `src` to `dst` gets: Toeplitz
    /// over source address, destination address, source port and
    /// destination port, in network byte order.
    pub fn hash(&self, src: SocketAddrV4, dst: SocketAddrV4) -> u32 {
        let mut input = [0u8; 12];
        input[0..4].copy_from_slice(&src.ip().octets());
        input[4..8].copy_from_slice(&dst.ip().octets());
        input[8..10].copy_from_slice(&src.port().to_be_bytes());
        input[10..12].copy_from_slice(&dst.port().to_be_bytes());
        toeplitz(&self.key, &input)
    }

    /// The receive queue for a frame from `src` to `dst`: the table
    /// entry the low bits of the hash point at.
    pub fn queue(&self, src: SocketAddrV4, dst: SocketAddrV4) -> u32 {
        if self.table.is_empty() {
            return 0;
        }
        self.table[self.hash(src, dst) as usize % self.table.len()]
    }

    /// Reads the key and the table of `iface` from its driver.
    pub fn read(iface: &str) -> io::Result<Rss> {
        ethtool::get_rss(iface)
    }
}

/// For `tcp_connect`: only local ports whose replies the NIC puts on
/// `queue`, the queue of the stack that opens the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RssPorts {
    pub rss: Rss,
    pub queue: u32,
}

impl RssPorts {
    /// Will the replies of the connection `local` -> `remote` arrive on
    /// our queue? They come from `remote` to `local`.
    pub fn lands_here(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
    ) -> bool {
        self.rss.queue(remote, local) == self.queue
    }
}

mod ethtool {
    use super::Rss;
    use std::io;
    use std::mem::size_of;

    // <linux/sockios.h>, <linux/ethtool.h> at v7.0.
    const SIOCETHTOOL: libc::c_ulong = 0x8946;
    const ETHTOOL_GRSSH: u32 = 0x46;
    /// `hfunc` bit 0 (ETH_RSS_HASH_TOP_BIT): Toeplitz.
    const ETH_RSS_HASH_TOP: u8 = 1;

    /// struct ethtool_rxfh, without its flexible `rss_config[]` tail
    /// (the table as u32s, then the key bytes), which follows it in the
    /// same buffer.
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct RxfhHead {
        cmd: u32,
        rss_context: u32,
        indir_size: u32,
        key_size: u32,
        hfunc: u8,
        input_xfrm: u8,
        rsvd8: [u8; 2],
        rsvd32: u32,
    }

    #[repr(C)]
    struct Ifreq {
        name: [u8; libc::IFNAMSIZ],
        data: *mut libc::c_void,
        _pad: [u8; 16],
    }

    /// One SIOCETHTOOL call with `buf` as its argument.
    fn call(fd: i32, iface: &str, buf: &mut [u32]) -> io::Result<()> {
        let mut ifr = Ifreq {
            name: [0; libc::IFNAMSIZ],
            data: buf.as_mut_ptr().cast(),
            _pad: [0; 16],
        };
        let n = iface.len().min(libc::IFNAMSIZ - 1);
        ifr.name[..n].copy_from_slice(&iface.as_bytes()[..n]);
        // SAFETY: ifr is a valid ifreq whose data points at `buf`, which
        // is aligned for u32, outlives the call, and is as long as the
        // sizes in its header say (the kernel copies at most that much).
        let r = unsafe { libc::ioctl(fd, SIOCETHTOOL, &mut ifr) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn write_head(buf: &mut [u32], h: RxfhHead) {
        let w = [
            h.cmd,
            h.rss_context,
            h.indir_size,
            h.key_size,
            u32::from_ne_bytes([h.hfunc, h.input_xfrm, 0, 0]),
            0,
        ];
        buf[..6].copy_from_slice(&w);
    }

    fn read_head(buf: &[u32]) -> RxfhHead {
        let b = buf[4].to_ne_bytes();
        RxfhHead {
            cmd: buf[0],
            rss_context: buf[1],
            indir_size: buf[2],
            key_size: buf[3],
            hfunc: b[0],
            input_xfrm: b[1],
            ..RxfhHead::default()
        }
    }

    pub fn get_rss(iface: &str) -> io::Result<Rss> {
        const HEAD: usize = size_of::<RxfhHead>() / 4;
        // SAFETY: socket(2) takes no pointers; the result is checked.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a socket we just opened and own from here on.
        let _own = unsafe {
            <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd)
        };
        // First call with both sizes 0: the driver says how big they are.
        let mut buf = vec![0u32; HEAD];
        let ask = RxfhHead {
            cmd: ETHTOOL_GRSSH,
            ..RxfhHead::default()
        };
        write_head(&mut buf, ask);
        call(fd, iface, &mut buf)?;
        let sizes = read_head(&buf);
        let (n, k) = (sizes.indir_size as usize, sizes.key_size as usize);
        if n == 0 || k == 0 || n > 4096 || k > 256 {
            return Err(io::Error::other(format!(
                "{iface}: RSS table of {n} entries, key of {k} bytes"
            )));
        }
        buf = vec![0u32; HEAD + n + k.div_ceil(4)];
        write_head(
            &mut buf,
            RxfhHead {
                indir_size: n as u32,
                key_size: k as u32,
                ..ask
            },
        );
        call(fd, iface, &mut buf)?;
        let got = read_head(&buf);
        if got.hfunc != ETH_RSS_HASH_TOP || got.input_xfrm != 0 {
            return Err(io::Error::other(format!(
                "{iface}: RSS hash function {:#x}, transform {:#x}: not \
                 plain Toeplitz",
                got.hfunc, got.input_xfrm
            )));
        }
        let table = buf[HEAD..HEAD + n].to_vec();
        let key = buf[HEAD + n..]
            .iter()
            .flat_map(|w| w.to_ne_bytes())
            .take(k)
            .collect();
        Ok(Rss { key, table })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// The key and the IPv4/TCP examples of Microsoft's "Verifying the
    /// RSS Hash Calculation" (also in DPDK's test_thash.c).
    const MS_KEY: [u8; 40] = [
        0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d,
        0x43, 0xa3, 0x8f, 0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4,
        0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b,
        0xbe, 0xac, 0x01, 0xfa,
    ];

    fn sa(a: [u8; 4], p: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::from(a), p)
    }

    #[test]
    fn microsoft_examples() {
        let rss = Rss {
            key: MS_KEY.to_vec(),
            table: vec![0, 1],
        };
        // (destination, source, IPv4 only, with TCP ports)
        let cases = [
            (
                sa([161, 142, 100, 80], 1766),
                sa([66, 9, 149, 187], 2794),
                0x323e8fc2,
                0x51ccc178,
            ),
            (
                sa([65, 69, 140, 83], 4739),
                sa([199, 92, 111, 2], 14230),
                0xd718262a,
                0xc626b0ea,
            ),
            (
                sa([12, 22, 207, 184], 38024),
                sa([24, 19, 198, 95], 12898),
                0xd2d0a5de,
                0x5c2b394a,
            ),
        ];
        for (dst, src, ip_only, tcp) in cases {
            let mut ips = [0u8; 8];
            ips[..4].copy_from_slice(&src.ip().octets());
            ips[4..].copy_from_slice(&dst.ip().octets());
            assert_eq!(toeplitz(&MS_KEY, &ips), ip_only);
            assert_eq!(rss.hash(src, dst), tcp);
        }
    }

    #[test]
    fn ports_that_land_here() {
        let rss = Rss {
            key: MS_KEY.to_vec(),
            table: (0..128).map(|i| i % 4).collect(),
        };
        let remote = sa([10, 128, 0, 47], 80);
        let mut per_queue = [0u32; 4];
        for port in 49152..=65535u16 {
            let local = sa([10, 128, 0, 60], port);
            let q = rss.queue(remote, local);
            per_queue[q as usize] += 1;
            let p = RssPorts {
                rss: rss.clone(),
                queue: q,
            };
            assert!(p.lands_here(local, remote));
        }
        // Every queue gets a fair share of the ephemeral range.
        assert!(per_queue.iter().all(|&n| n > 3500), "{per_queue:?}");
    }

    #[test]
    fn connect_picks_ports_for_its_queue() {
        let rss = Rss {
            key: MS_KEY.to_vec(),
            table: (0..128).map(|i| i % 4).collect(),
        };
        let remote = sa([10, 128, 0, 1], 6379);
        let cfg = crate::config::Config {
            ip: Ipv4Addr::new(10, 128, 0, 60),
            gateway: Some(Ipv4Addr::new(10, 128, 0, 1)),
            prefix_len: 32,
            ..Default::default()
        };
        let ports = RssPorts { rss, queue: 2 };
        let mut stack = crate::Stack::new(crate::config::Config {
            tcp: crate::config::TcpConfig {
                rss_ports: Some(ports.clone()),
                ..Default::default()
            },
            ..cfg
        });
        for _ in 0..200 {
            let h = stack.tcp_connect(0, remote).unwrap();
            let local = stack.tcp_info(h).unwrap().local;
            assert!(ports.lands_here(local, remote), "{local}");
        }
    }
}
