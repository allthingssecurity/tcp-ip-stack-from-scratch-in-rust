// Runs in the NIC driver for every received frame. Frames for one IPv4
// address (ours, set by the loader) go to the AF_XDP socket bound to the
// receive queue they arrived on; everything else, SSH included, goes on to
// the kernel's stack.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action::XDP_PASS,
    macros::{map, xdp},
    maps::{Array, XskMap},
    programs::XdpContext,
};
use core::ptr::read_unaligned;

// One AF_XDP socket per receive queue, indexed by queue number.
#[map]
static XSKS: XskMap = XskMap::with_max_entries(64, 0);

// [0]: the IPv4 address we own, in network byte order (0: none yet).
#[map]
static TARGET: Array<u32> = Array::with_max_entries(1, 0);

#[xdp]
pub fn steer(ctx: XdpContext) -> u32 {
    if !ours(&ctx) {
        return XDP_PASS;
    }
    // SAFETY: ctx.ctx is the xdp_md the kernel passed to this program.
    let queue = unsafe { (*ctx.ctx).rx_queue_index };
    // No socket on this queue: let the kernel have the frame.
    XSKS.redirect(queue, 0).unwrap_or(XDP_PASS)
}

#[inline(always)]
fn ours(ctx: &XdpContext) -> bool {
    let (start, end) = (ctx.data(), ctx.data_end());
    // Ethernet (14) + the IPv4 header up to the destination address (20).
    if start + 34 > end {
        return false;
    }
    // SAFETY: the check above proves bytes start..start+34 are in the frame.
    let ethertype =
        u16::from_be(unsafe { read_unaligned((start + 12) as *const u16) });
    let dst = unsafe { read_unaligned((start + 30) as *const u32) };
    match TARGET.get(0) {
        Some(&t) => ethertype == 0x0800 && t != 0 && dst == t,
        None => false,
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
