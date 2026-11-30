// Runs in the NIC driver (or, in generic mode, early in the kernel's
// receive path) for every frame that arrives on the interface. IPv4
// frames for our address go to the AF_XDP socket bound to the queue they
// arrived on; everything else, ARP and SSH included, goes on to the
// kernel's stack as if we were not there.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action::XDP_PASS,
    macros::{map, xdp},
    maps::{Array, PerCpuArray, XskMap},
    programs::XdpContext,
};
use core::ptr::read_unaligned;

/// One AF_XDP socket per receive queue, indexed by queue number. rnet
/// puts its socket in when it starts; the kernel takes it out when the
/// socket closes.
#[map]
static XSKS: XskMap = XskMap::with_max_entries(64, 0);

/// [0]: the IPv4 address rnet owns, network byte order (0: none).
#[map]
static TARGET: Array<u32> = Array::with_max_entries(1, 0);

/// Frames per CPU: [0] redirected to a socket, [1] not ours (passed),
/// [2] ours but no socket on that queue (passed).
#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(3, 0);

const REDIRECTED: u32 = 0;
const NOT_OURS: u32 = 1;
const NO_SOCKET: u32 = 2;

#[xdp]
pub fn steer(ctx: XdpContext) -> u32 {
    if !ours(&ctx) {
        count(NOT_OURS);
        return XDP_PASS;
    }
    // SAFETY: ctx.ctx is the xdp_md the kernel passed to this program.
    let queue = unsafe { (*ctx.ctx).rx_queue_index };
    // The flags argument is the action when the slot is empty: no socket
    // on this queue means the kernel gets the frame.
    match XSKS.redirect(queue, u64::from(XDP_PASS)) {
        Ok(action) => {
            count(REDIRECTED);
            action
        }
        Err(action) => {
            count(NO_SOCKET);
            action
        }
    }
}

#[inline(always)]
fn ours(ctx: &XdpContext) -> bool {
    let (start, end) = (ctx.data(), ctx.data_end());
    // Ethernet (14) + the IPv4 header up to the destination address (20).
    // The verifier refuses the program without this check.
    if start + 34 > end {
        return false;
    }
    // SAFETY: the check above proves bytes start..start+34 are in the
    // frame; the reads are unaligned because the IP header is at 14.
    let (ethertype, dst) = unsafe {
        (
            u16::from_be(read_unaligned((start + 12) as *const u16)),
            read_unaligned((start + 30) as *const u32),
        )
    };
    match TARGET.get(0) {
        Some(&t) => ethertype == 0x0800 && t != 0 && dst == t,
        None => false,
    }
}

#[inline(always)]
fn count(i: u32) {
    if let Some(p) = STATS.get_ptr_mut(i) {
        // SAFETY: a per-CPU slot: only this CPU writes it, and XDP
        // programs do not nest on one CPU.
        unsafe { *p += 1 };
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
