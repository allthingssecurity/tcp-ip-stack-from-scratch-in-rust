//! rnet: a TCP/IP stack in user space, built chapter by chapter in
//! "A TCP/IP Stack from Scratch in Rust".
//!
//! The protocol code is sans-I/O: [`Stack`] never reads a clock, a device
//! or a random number. The caller passes the time in, hands it each frame
//! as `&[u8]`, and gives it somewhere to write outgoing frames (a [`Tx`]).
//! [`run`] is the thin driver that owns a [`dev::Device`], the clock and
//! poll(2); [`exec`] is the executor for async applications (chapter 13);
//! [`sim`] wires two stacks together in virtual time for tests.
//! See DESIGN.md in the workspace for the module map.

// Only the device layer talks to the kernel; it opts back in.
#![deny(unsafe_code)]

pub mod arp;
pub mod buf;
pub mod checksum;
pub mod config;
#[allow(unsafe_code)]
pub mod dev;
pub mod eth;
pub mod exec;
pub mod icmp;
pub mod ipv4;
pub mod rng;
pub mod run;
pub mod sim;
pub mod socket;
pub mod stack;
pub mod stats;
pub mod tcp;
pub mod time;
pub mod trace;
pub mod udp;
mod wire;

pub use buf::{FrameQueue, Tx};
pub use config::Config;
pub use eth::MacAddr;
pub use socket::{Error, IcmpEvent, IcmpHandle, TcpHandle, UdpHandle};
pub use stack::Stack;
pub use std::net::{Ipv4Addr, SocketAddrV4};
pub use time::Instant;
