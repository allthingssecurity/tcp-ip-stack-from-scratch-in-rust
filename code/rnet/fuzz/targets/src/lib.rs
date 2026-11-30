//! What chapter 17 fuzzes. A target takes raw bytes and either returns
//! or panics, and every panic is a bug: in rnet, or in rnet's behaviour as
//! an invariant in check.rs describes it. Three engines drive the same
//! targets: libFuzzer (../libfuzzer, route a), our own coverage-guided
//! rfuzz (route b) and the structure-aware generator (route c, in
//! ../rfuzz/src/generate.rs).

pub mod alloc;
pub mod check;
pub mod crash;
pub mod frag;
pub mod parsers;
pub mod record;
pub mod stack;

// Counts live heap bytes, so a target can check that rnet's memory stays
// bounded (reassembly, the ARP queue) without reaching into it.
#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// Every target, in the order the chapter's tables list them.
pub const TARGETS: &[&str] = &[
    "eth", "arp", "ipv4", "icmp", "udp", "tcp", "trace", "frag", "stack",
];

/// The longest input worth trying: one frame for a parser, a few dozen
/// records for the targets that take a sequence.
pub fn max_len(target: &str) -> usize {
    match target {
        "stack" | "frag" => 8192,
        _ => 1600,
    }
}

/// Runs `target` on `data`. Panics are the findings.
pub fn run(target: &str, data: &[u8]) {
    match target {
        "eth" => parsers::eth(data),
        "arp" => parsers::arp(data),
        "ipv4" => parsers::ipv4(data),
        "icmp" => parsers::icmp(data),
        "udp" => parsers::udp(data),
        "tcp" => parsers::tcp(data),
        "trace" => parsers::trace(data),
        "frag" => frag::run(data),
        "stack" => stack::run(data),
        t => panic!("no target {t}"),
    }
}
