# A TCP/IP Stack from Scratch in Rust: the code

This is the code for the book **[A TCP/IP Stack from Scratch in Rust](https://leanpub.com/tcpipstackfromscratchinrust)**.
The book builds `rnet`, a TCP/IP stack in user space, one layer at a time: Ethernet and ARP, IPv4 and ICMP, UDP,
then TCP with retransmission, flow control, CUBIC, SACK and timestamps. Then it makes the stack fast with an
executor, AF_XDP and many cores, and puts `rginx`, a small nginx-style server, on top. Every chapter tests rnet
against the Linux kernel's own stack, packet by packet.

Every program here ran on Google Cloud VMs. `results/raw/` holds the outputs the book quotes (including packet
captures), and `results/verify/` holds the reruns on fresh VMs.

## What's where

| Folder | Chapter | What it covers |
|---|---|---|
| `code/lab/` | 2 | create, set up, use and delete the lab VMs with `gcloud` |
| `code/rnet/` | all | the stack itself: a sans-I/O core, devices (TAP, AF_XDP), apps, tests, the simulator and the fuzzer |
| `code/ch00-probe/` | 2 | checks of the lab: TAP, network namespaces, AF_XDP and XDP programs |
| `code/ref-kernel/` | 6 to 12 | the same exchanges run against the Linux kernel, as a reference |
| `code/ch01-why/` | 1 | why write a TCP/IP stack |
| `code/ch02-lab/` | 2 | the lab |
| `code/ch03-ethernet/` | 3 | Ethernet and ARP |
| `code/ch04-ipv4/` | 4 | IPv4 and ICMP |
| `code/ch05-udp/` | 5 | UDP and a socket API |
| `code/ch06-handshake/` | 6 | opening a connection |
| `code/ch07-seq/` | 7 | sequence numbers |
| `code/ch08-retransmit/` | 8 | reliable delivery |
| `code/ch09-window/` | 9 | flow control |
| `code/ch10-close/` | 10 | closing |
| `code/ch11-congestion/` | 11 | congestion control |
| `code/ch12-sack/` | 12 | SACK and timestamps |
| `code/ch13-async/` | 13 | an executor and real applications |
| `code/ch14-afxdp/` | 14 | AF_XDP |
| `code/ch15-multicore/` | 15 | many cores |
| `code/ch16-rginx/` | 16 | rginx, the nginx-style server |
| `code/ch17-defence/` | 17 | defence: hostile packets and fuzzing |
| `code/ch18-testing/` | 18 | testing a network stack: the seeded simulator and scripted exchanges |
| `code/ch19-design/` | 19 | what it cost and what it is good for |
| `code/tools/` | | the script that checks the book's code listings against this code |

`code/rnet/DESIGN.md` is a one-page map of rnet's rules and modules.

## Getting started

What you need on your own computer, and where the book explains it:

- **A terminal and git**, to fetch this code (on macOS, `xcode-select --install` brings git).
- **The `gcloud` command line and a Google Cloud project with billing attached**, to create, reach and delete the
  lab VMs. The free e2-micro covers most chapters; the measuring runs and chapters 14 to 16 use paid machines.
- **No Rust on your computer.** Everything builds on the VMs with Ubuntu's Rust 1.97, which `code/lab/setup-vm.sh`
  installs.

The book's "Before you start" section walks through all of this from zero (installing `gcloud`, the project, a
budget alert, and deleting everything afterwards); chapter 2 builds the lab. In short:

```
git clone https://github.com/allthingssecurity/tcp-ip-stack-from-scratch-in-rust
cd tcp-ip-stack-from-scratch-in-rust/code/lab
gcloud config set project YOUR-PROJECT-ID
./free-vm.sh tcp1
```

Chapter 2 of the book walks through the rest. Delete your VMs when you finish a chapter; `code/lab/down.sh` does it.

