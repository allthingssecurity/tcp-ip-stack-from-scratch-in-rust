# Lab feasibility probe: A TCP/IP Stack from Scratch in Rust

Date 2026-11-29. Google Cloud us-central1-a, Ubuntu 24.04.5, kernel 7.0.0-1018-gcp on every VM.
Every number below comes from a `results/raw/probe-*.txt` file named next to it (first line of each file:
VM, machine type, kernel, date). Project id written as my-project, login name as user.

## Summary

| Item | Result |
|---|---|
| 1 Toolchain | Ubuntu ships **rustc-1.97 / cargo-1.97 (1.97.1, LLVM 22.1.6)** in noble-updates, with rustfmt-1.97, rust-1.97-clippy, rust-1.97-src. Plain `rustc`/`cargo` packages are 1.75. A libc crate builds on the e2-micro in 11.7 s, 256 MB peak. New `inside-vm-setup.sh` works on a fresh e2-micro (211 s). |
| 2 TAP + netns | Works without root after one `sudo ip tuntap add ... user $USER`. tap-read (63 lines, std + libc) prints the kernel's ARP requests for 10.0.0.2. TAP inside a netns, TAP moved into a netns after attach, and veth between two netns all work. |
| 3 XDP toolchain | Aya works. **Recommended: Ubuntu's rustc 1.97 for everything**, aya-ebpf 0.2.1 + aya 0.14.0 (picked automatically by `rust-version = "1.97"` + `resolver = "3"`), `-Z build-std=core` unlocked with `RUSTC_BOOTSTRAP=1`, bpf-linker 0.13.0 release binary. Current Aya (aya 0.16.0 / aya-ebpf 0.3.0) needs rustc 1.98, so a rustup nightly; also tested, works. C fallback (clang 18 + the same Rust loader) works too. |
| 4 AF_XDP | **gVNIC (gve, n2-standard-2): native XDP and AF_XDP zero-copy work**, after creating the VM with `queue-count=2` and running `ethtool -L ens4 rx 1 tx 1`. With the default queue count (1) XDP cannot load at all. **virtio-net (e2): no native XDP** (`any_header_sg required`), no zero-copy; generic XDP + copy mode works. |
| 5 Own IP | Alias IP /32 via gcloud; guest agent adds `local <ip> dev ens4 proto 66`. `ip_aliases = false` + agent restart removes it and keeps it off across reboots. Then ICMP/SYN/UDP for the alias reach the NIC, the kernel stays silent (IpInAddrErrors), and our XDP program + AF_XDP zero-copy socket receive them. The VM never sees ARP for the alias; only the gateway answers ARP, and only for itself. |
| 6 Baselines | `ss -ti` on curl to nginx, netem loss/delay on a veth, iperf3 between namespaces: all run on the e2-micro. |

## 1. Toolchain (probe-apt.txt, probe-apt-rust.txt, probe-cargo-micro.txt)

- `apt-cache search` in noble lists rustc-1.74 ... 1.85, 1.89, 1.91, **1.97**. `rustc-1.97 1.97.1+dfsg~24.04-0ubuntu1~24.04.1`
  comes from `noble-updates/universe`, as do `cargo-1.97`, `rustfmt-1.97`, `rust-1.97-clippy`, `rust-1.97-src`.
- The binaries live in `/usr/lib/rust-1.97/bin`; `inside-vm-setup.sh` symlinks them into `/usr/local/bin`, so plain
  `cargo`, `rustc`, `rustfmt`, `cargo clippy` work in non-interactive SSH commands too.
- Tiny cargo project with `libc = "0.2"` (resolved to libc 0.2.191) on the e2-micro: `cargo fetch` 1.7 s with an
  empty registry; clean `cargo build --release` **11.67 s wall, 255,864 KB max RSS**; clippy 2.9 s.
- rustfmt's default width is 100; STYLE.md wants 80, so `code/ch00-probe/rustfmt.toml` sets `max_width = 80`. The
  rnet workspace needs the same file.
- Packages (probe-apt.txt, probe-tap-up.txt):

| Package | noble | Notes |
|---|---|---|
| wrk | 4.1.0-4build2 | `wrk debian/4.1.0-4build2 [epoll]` |
| wrk2 | not packaged | build from source on the client VM if chapter 16 needs constant-rate load |
| nghttp2-client | 1.59.0-1ubuntu0.4 | provides `/usr/bin/h2load` (nghttp2/1.59.0) |
| xdp-tools | 1.4.2-1ubuntu4 | `xdp-loader` works (`features`, `load`); **`xdp-bench` fails on kernel 7.0**: `failed to find kernel BTF type ID of 'xdp_redirect_map_err'` (probe-xdp-gve-1queue.txt) |
| packetdrill | not packaged | chapter 18's own runner as planned, or build from source |
| cargo-fuzz | not packaged | needs a nightly (sanitizers); chapter 17 not probed |
| hping3, tshark 4.2.2, tcpdump 4.99.4, iperf3 3.16, nginx 1.24.0, bpftrace 0.20.2, rt-tests 2.5, linux-tools-7.0.0-1018-gcp | yes | all installed by setup |

- `code/lab/inside-vm-setup.sh` (rewritten): 2 GB swap; build-essential, pkg-config, git, rustc/cargo/rustfmt/clippy
  1.97; tcpdump, tshark, iproute2, iputils-ping/arping, ethtool, iperf3, nginx (disabled), redis-tools,
  netcat-openbsd, curl, jq, wrk, nghttp2-client, hping3, xdp-tools, rt-tests, bpftrace, python3, linux-tools.
  `DEBIAN_FRONTEND=noninteractive` keeps tshark and iperf3 from asking; `NEEDRESTART_SUSPEND=1` keeps needrestart
  quiet. **`./setup-vm.sh NAME` on a fresh e2-micro: 211 s; on n2-standard-2: 89 s.**

## 2. TAP and namespaces (probe-tap.txt, probe-netns.txt, probe-tap-up.txt)

- `code/ch00-probe/tap-read/` (63 lines): `open("/dev/net/tun")`, `ioctl(TUNSETIFF)` with `IFF_TAP | IFF_NO_PI`,
  one `read()` = one frame. rustfmt (80 columns) and clippy `-D warnings` clean.
- Run as the normal user after `sudo ip tuntap add dev tap0 mode tap user $USER`; `ping -c 3 10.0.0.2` from the
  kernel side gives `42 bytes ... > ff:ff:ff:ff:ff:ff type 0x0806  ARP op 1: who has 10.0.0.2? tell 10.0.0.1`.
- Before a process attaches, tap0 is `NO-CARRIER ... state DOWN`; once attached, `LOWER_UP ... state UP`.
- Two gotchas, both handled by the new `code/lab/tap-up.sh`:
  1. **udev changes the TAP's MAC** a moment after it appears (MACAddressPolicy=persistent): the first frame left
     with 06:08:c4:d7:81:df, the rest with 4a:2a:d2:ab:79:f9. Even `ip link set address` right after creation got
     overwritten. `udevadm settle` first, then set the MAC: frames then carry 02:00:00:00:00:01.
  2. With IPv6 on, the kernel sends MLD reports and neighbour solicitations (0x86dd) as soon as the link is up;
     `net.ipv6.conf.tap0.disable_ipv6=1` keeps captures to what we send.
- Namespaces (`code/ch00-probe/netns/run.sh`): (A) TAP created inside netns `peer`, tap-read run there as the user
  via `ip netns exec peer setpriv --reuid=...`: sees the peer's ARP; the root namespace does not see the device.
  (B) tap-read attaches in the root namespace, then `ip link set tap2 netns a`: the fd keeps working, ARP from
  namespace `a` arrives. (C) veth `a <-> b`: ping 0.071 ms avg. Recommended two-ended setup: (B) or (A), so the
  kernel peer has its own routing table and netem can sit on its side.

## 3. XDP program toolchain (probe-aya-*.txt, probe-rustup-clash.txt, probe-afxdp-rx-gve-c.txt)

Current crate versions (crates.io, probe-aya-msrv.txt): aya 0.16.0, aya-ebpf 0.3.0, aya-log 0.4.0 (all
rust-version 1.98.0); the previous releases aya 0.14.0, aya-ebpf 0.2.1, aya-log 0.3.0 have rust-version 1.87.0.
bpf-linker v0.13.0 (2026-11-02) ships a static x86_64 musl binary (100 MB).

| Option | What the reader installs | Setup time | Clean build of xsk-ebpf + xsk | Result |
|---|---|---|---|---|
| **B' (recommended)**: Ubuntu rustc 1.97.1 + rust-1.97-src, `RUSTC_BOOTSTRAP=1`, aya-ebpf 0.2.1, aya 0.14.0 | `inside-xdp-setup.sh`: rust-1.97-src, zstd, clang, llvm, libbpf-dev, bpf-linker binary | 46 s on e2-micro; 8 s apt + under 1 s download on n2 | **n2-standard-2: 107.2 s, 895 MB peak** (107.5 s with crates.io fetch); **e2-micro: 1371 s** (eBPF half 13 min, aya 10 min), 649 MB peak | builds, loads, zero-copy RX works |
| A: rustup nightly-2026-11-25 (rustc 1.102.0-nightly) + rust-src, aya-ebpf 0.3.0, aya 0.16.0 | B' + rustup (668 MB in ~/.rustup) | 13 s on n2 | n2-standard-2: 70.6 s, 951 MB peak | builds, loads, binds zero-copy |
| C: XDP program in C (clang 18.1.3, libbpf headers), Rust loader on aya 0.14 | clang, libbpf-dev | in B' | clang 0.04 s | loads via `XSK_OBJ=steer.o`, zero-copy RX works |

Findings:
- aya-ebpf 0.3.0 with Ubuntu's 1.97: `error: rustc 1.97.1 is not supported by ... aya-ebpf@0.3.0 requires rustc 1.98.0`.
  Pinning aya-ebpf =0.2.1 is not enough (it pulls aya-build 0.2.1, also 1.98). `rust-version = "1.97"` plus
  `resolver = "3"` in Cargo.toml makes cargo pick aya-build 0.2.0 by itself. **A Cargo.lock written earlier by a
  plain resolve keeps the bad version**: delete it or commit a lock generated with rust-version set (the probe
  commits both locks).
- Ubuntu's rustc lists `bpfel-unknown-none`; `rust-1.97-src` installs the library sources where its sysroot looks
  (`/usr/lib/rust-1.97/lib/rustlib/src/rust/library`, with compiler-builtins in tree), so `-Z build-std=core`
  works offline once `RUSTC_BOOTSTRAP=1` is set. bpf-linker 0.13.0 reads rustc 1.97's LLVM 22 bitcode.
- aya 0.14 -> 0.16 API changes hit our loader: `attach_to_if_index(ifindex, mode)` became `attach(ifindex, mode)`
  (takes a name or an index), and `Array::set(i, value, 0)` became `Array::set(i, &value, 0)`.
- **Installing rustup breaks Ubuntu's `cargo fmt` and `cargo clippy`** even with `--no-modify-path`: cargo looks
  for subcommands in `~/.cargo/bin` first and finds rustup's proxies, which point at a nightly without those
  components (`error: 'cargo-fmt' is not installed for the toolchain 'nightly-2026-11-25...'`). Another reason for
  option B': one toolchain from apt for the whole book.
- The e2-micro's Aya build is 13x slower than the n2's (CPU credits run out), so chapter 14 builds on its n2 VM.

## 4. AF_XDP on Google Cloud NICs (probe-nic-*.txt, probe-xdp-gve-*.txt, probe-afxdp-*.txt)

| | gVNIC, n2-standard-2 | virtio-net, e2-micro |
|---|---|---|
| `ethtool -i` | `driver: gve`, version 1.0.0, "GQI QPL queue format" (dmesg) | `driver: virtio_net` |
| `ethtool -l` default | RX 1, TX 1 (max 1) | Combined 2 (max 2) |
| with `--network-interface=nic-type=GVNIC,queue-count=2` | max RX 2, TX 2 | n/a |
| MTU | 1460 (maxmtu 1460) | 1460 |
| `xdp-loader features` | BASIC, REDIRECT, XSK_ZEROCOPY yes; NDO_XMIT, RX_SG no | BASIC, REDIRECT, XSK_ZEROCOPY, RX_SG yes; NDO_XMIT no |
| native XDP | **only with queues <= max/2** (see below) | **refused**: `virtio_net: XDP expects header/data in single page, any_header_sg required` |
| generic (skb) XDP | attaches | attaches |
| AF_XDP zero-copy bind (2048 and 4096 frames) | **ok, zero-copy yes** (with and without an XDP program) | `FAILED: Invalid argument (errno 22)` |
| AF_XDP copy bind | ok (native and skb) | ok (with skb XDP or none) |

- Default n2-standard-2 + gVNIC (1 queue): `ip link set dev ens4 xdpdrv obj xdp_pass.o sec xdp` gives
  `Error: gve: XDP load failed: The number of configured RX queues should be equal to the number of configured TX
  queues and the number of configured RX/TX queues should be less than or equal to half the maximum number of
  RX/TX queues.` (dmesg: `... RX queues 1 ... TX queues 1 ... half the maximum number of RX/TX queues 1`).
  `ethtool -L` cannot help because the maximum is 1.
- Fix: create the VM with `queue-count=2` (`./free-vm.sh tcp-n2 n2-standard-2 --network-interface=nic-type=GVNIC,queue-count=2`),
  then `sudo ethtool -L ens4 rx 1 tx 1`; native attach then succeeds (`prog/xdp id 127 name xdp_pass ... jited`).
  Every attach, detach and zero-copy setup resets the link (`gve ... ens4: Device link is up.`), and SSH survived
  every one. Run these steps under nohup anyway (`code/ch00-probe/xdp-c/native-attach.sh`).
- **`ethtool -L` does not survive a reboot**: after `systemctl reboot` the n2 was back to RX 2 / TX 2
  (probe-n2-after-reboot.txt). Chapter 14's run script must set it every time.
- Only one XDP program per interface: a second loader on the same NIC fails with `bpf_link_create ... Device or
  resource busy`. Multi-queue (chapter 15) needs one process that loads `steer` and puts every queue's socket into
  XSKMAP.
- Our own Rust AF_XDP code (`code/ch00-probe/xsk/`, libc only, own `#[repr(C)]` copies of the if_xdp.h structs,
  UMEM + fill + RX rings, poll loop) was enough; `XDP_OPTIONS` reports whether the socket really is zero-copy
  (binding with an explicit `XDP_ZEROCOPY` or `XDP_COPY`, never 0, so no silent fallback).

## 5. Our own IP on Google Cloud (probe-alias-*.txt, probe-afxdp-rx-*.txt, probe-arp-gateway.txt, probe-firewall.txt)

- `./alias-ip.sh tcp-n2 add` (gcloud `network-interfaces update --aliases=/32`) got 10.128.0.43 next to the primary
  10.128.0.42. Guest agent google-guest-agent 20250116.00 logged `Changing forwarded IPs for 42:01:0a:80:00:2a from
  [] to ["10.128.0.43"]` and added `local 10.128.0.43 dev ens4 proto 66 scope host` to table local (no address on
  ens4). The kernel then answers: ping replies, `RST` on closed port 7000, `SYN-ACK` on port 22.
- `./alias-ip.sh tcp-n2 own`: writes `[IpForwarding] ip_aliases = false` to `/etc/default/instance_configs.cfg`
  (the file did not exist; only `.distro` did), restarts google-guest-agent; the agent itself removed the route
  (`from ["10.128.0.43"] to [] by removing`). Still absent 60 s later and after a reboot.
- After that, from tcp-micro1: ping 100% loss, `nc -z` times out. tcpdump on the n2 shows 3 echo requests and the
  SYN plus its 2 retransmissions arriving at ens4 (dst MAC = the VM's own 42:01:0a:80:00:2a, src MAC = gateway
  42:01:0a:80:00:01) and nothing sent back; nstat: `IpInAddrErrors 6`; ip_forward = 0.
- With `steer` (Aya) in native mode and a zero-copy socket on queue 0 (`sudo ./xsk ens4 0 10.128.0.43 zc native 35 4096`):
  user space received all 7 frames (`ICMP type 8` x3, `TCP flags 0x02` x3, 53-byte UDP to 7001), 0 drops; tcpdump
  on ens4 during the same run saw 0 packets (redirected frames bypass AF_PACKET; use rnet's own capture), and ping to
  the primary IP kept working. Same with the C program. On the e2-micro (virtio) with skb XDP and copy mode: 6 of 6
  frames received.
- Gateway and ARP: `default via 10.128.0.1`, the VM's address is a /32, gateway MAC 42:01:0a:80:00:01 on both VMs.
  VM MACs are 42:01 + the primary IP's bytes. The gateway sends `who-has 10.128.0.42 tell 10.128.0.1` (the
  **primary** IP) every 6 s and the kernel replies; nobody ever ARPs for the alias. `arping` the gateway: answered
  in about 1.2 ms by 42:01:0a:80:00:01; arping another VM (10.128.0.41) or tcp-micro1's alias: no reply. So rnet
  never answers ARP on Google Cloud: it sends everything to the gateway MAC from the VM's MAC, and its XDP program
  must pass ARP to the kernel.
- The client's SYN carried `mss 1420` (MTU 1460 minus 40).
- Firewall: `default-allow-internal` (10.128.0.0/9, all ports) already admits client traffic in the default
  network. `./alias-ip.sh NAME firewall CLIENT` creates the narrow rule `rnet-lab-from-client` (INGRESS, source
  the client's /32, target tag rnet-lab, icmp,tcp:7000-7999,udp:7000-7999) for projects without it; created,
  tested, deleted.

## 6. Kernel-stack baselines (probe-baselines.txt), e2-micro

- `ss -tin` during a rate-limited curl of a 50 MB file from localhost nginx: `cubic wscale:7,7 rto:201
  rtt:0.046/0.021 ... mss:65483 ... cwnd:10 ... rwnd_limited:2037ms(100.0%)`.
- iperf3 over a veth between two namespaces, 5 s: 25.3 Gbit/s (a burst on a shared core, not a benchmark).
- `tc qdisc add dev va root netem loss 1% delay 10ms`: ping 10.13 ms avg; iperf3 17.8 Mbit/s with 69
  retransmissions; netem counted 35 drops of 7648 packets.

## Recommended lab design (chapters 2-16)

| Chapters | VM | Why |
|---|---|---|
| 2-7, 10, 17, 18 (TAP, netns, captures, correctness) | free e2-micro, `free-vm.sh` + `setup-vm.sh` (211 s) + `tap-up.sh` | everything runs; builds of libc-only crates take seconds |
| 8, 9, 11, 12, 13 (netem graphs, throughput, redis-benchmark) | e2-standard-2 for the measuring runs | the e2-micro runs out of CPU credits within seconds; correctness steps still run on the e2-micro |
| 14 (AF_XDP) | server: n2-standard-2, gVNIC, `queue-count=2`, `ethtool -L ens4 rx 1 tx 1`, `alias-ip.sh add` + `own`, `inside-xdp-setup.sh` (builds in ~107 s); client: the e2-micro in the same VPC | zero-copy works on gve; on e2 (virtio) only generic XDP + copy, which still lets the reader run the chapter on the free VM, slower |
| 15 (many cores) | n2 with gVNIC and queue-count = 2 x the number of XDP queues wanted (for example n2-standard-4, queue-count=4, `ethtool -L rx 2 tx 2`) | gve needs queues <= max/2; **not probed**: whether queue-count may exceed the vCPU count, and RSS spread over 2+ queues |
| 16 (rginx) | same n2 server (n2-standard-4 or -8), client e2-small or n2-standard-2 with wrk, h2load; wrk2 built from source if needed | short sessions, deleted afterwards |

Toolchain for the book: Ubuntu's rustc/cargo 1.97 only. The rnet workspace declares `rust-version = "1.97"`,
`resolver = "3"`, commits Cargo.lock, and has rustfmt.toml `max_width = 80`. Chapter 14's XDP crate:
aya-ebpf =0.2.1, loader aya =0.14.0, `RUSTC_BOOTSTRAP=1 cargo build` for the eBPF half (state plainly what the
variable does). If the author prefers current Aya (0.16), the reader needs rustup nightly for both crates and must
add rustfmt/clippy to it.

## Costs

tcp-micro1 (e2-micro, ~70 min: free tier), first tcp-n2 (n2-standard-2, ~10 min), second tcp-n2 (n2-standard-2,
~55 min), 30 GB pd-standard boot disks. About 1.1 n2-hours at ~$0.097/h: **about $0.11**, plus cents for disks.
No egress beyond package and crate downloads. Chapter 14 session: ~$0.10/hour for the n2 server.

## Resources created and deleted

- VM tcp-micro1 (e2-micro, us-central1-a) and its boot disk: deleted.
- VM tcp-n2 (n2-standard-2, gVNIC, default queue count) and its boot disk: deleted, then recreated as tcp-n2
  (n2-standard-2, gVNIC, queue-count=2): deleted.
- Alias IP ranges 10.128.0.43/32 (tcp-n2) and 10.128.0.44/32 (tcp-micro1): released with the VMs.
- Firewall rule rnet-lab-from-client and network tag rnet-lab: deleted.
- End state: `gcloud compute instances list` and `gcloud compute disks list`: `Listed 0 items.`;
  `gcloud compute addresses list`: `Listed 0 items.`; firewall rules: only the four default-allow rules.

## Files

- `code/lab/`: `inside-vm-setup.sh` (rewritten), `setup-vm.sh` (comment), `free-vm.sh` (extra gcloud flags, for
  gVNIC), new `inside-xdp-setup.sh` (rust-src, bpf-linker, clang; `NIGHTLY=1` for rustup), new `alias-ip.sh`
  (add/own/remove/firewall/nofirewall), new `tap-up.sh`, new `record.sh` (runs a command, writes the header line,
  replaces project id and login name).
- `code/ch00-probe/`: `tap-read/`, `netns/run.sh`, `netns/baselines.sh`, `xdp-c/xdp_pass.c`, `xdp-c/steer.c`,
  `xdp-c/native-attach.sh`, `xsk-ebpf/` (Aya XDP program), `xsk/` (loader + AF_XDP receiver), `build-xsk.sh`,
  `bind-matrix.sh`, `rustfmt.toml`, `.cargo/config.toml`.
