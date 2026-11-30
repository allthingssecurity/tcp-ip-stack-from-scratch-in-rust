//! The other half of LLVM's SanitizerCoverage: the functions the
//! instrumented code calls. Built with `-C passes=sancov-module`, rustc
//! adds to every edge of rnet's control flow either a call to
//! `__sanitizer_cov_trace_pc_guard` (with `trace-pc-guard`) or an
//! increment of a byte in a table (with `inline-8bit-counters`); with
//! `trace-compares` it also calls a function before each comparison. We
//! define those functions here, in plain Rust.
//!
//! This crate is not instrumented (sancov-rustc.sh instruments rnet and
//! the targets only), and LLVM never instruments a function whose name
//! starts with `__sanitizer_`, so nothing here calls itself.
//!
//! Single-threaded: the fuzzer runs one input at a time on one thread,
//! so relaxed loads and stores are enough (they compile to plain moves).

use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU64};
use std::sync::atomic::{AtomicU32, AtomicUsize};

// ---- edges ---------------------------------------------------------

/// inline-8bit-counters: the table the linker gathered from every
/// instrumented module.
static COUNTERS: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static COUNTERS_LEN: AtomicUsize = AtomicUsize::new(0);

/// trace-pc-guard: guard N counts into `MAP[N]`.
const MAP_LEN: usize = 1 << 18;
static MAP: [AtomicU8; MAP_LEN] = [const { AtomicU8::new(0) }; MAP_LEN];
static GUARDS: AtomicU32 = AtomicU32::new(0);

/// Called by each instrumented module's constructor, before `main`. The
/// modules are linked into one binary, so each passes the same section.
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_8bit_counters_init(a: *mut u8, b: *mut u8) {
    let len = (b as usize).saturating_sub(a as usize);
    if len > COUNTERS_LEN.load(Relaxed) {
        COUNTERS.store(a, Relaxed);
        COUNTERS_LEN.store(len, Relaxed);
    }
}

/// Numbers the guards 1, 2, 3, ...; 0 would mean "not initialised".
///
/// # Safety
/// `start..stop` is the guard section the compiler emitted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard_init(
    start: *mut u32,
    stop: *mut u32,
) {
    // SAFETY: the compiler hands us its own section of u32 guards.
    if start == stop || unsafe { *start } != 0 {
        return;
    }
    let mut p = start;
    while p < stop {
        let n = GUARDS.load(Relaxed) + 1;
        GUARDS.store(n, Relaxed);
        // SAFETY: `p` is inside the section, which is ours to write.
        unsafe {
            *p = n.min(MAP_LEN as u32 - 1);
            p = p.add(1);
        }
    }
}

/// Called on every edge with that edge's guard.
///
/// # Safety
/// `guard` points at a guard numbered by the function above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard(guard: *mut u32) {
    // SAFETY: the instrumented code passes its own guard.
    let i = unsafe { *guard } as usize;
    if let Some(c) = MAP.get(i) {
        c.store(c.load(Relaxed).wrapping_add(1), Relaxed);
    }
}

/// The table of counters, one byte per edge, whichever mode built us.
pub fn counters() -> &'static mut [u8] {
    let p = COUNTERS.load(Relaxed);
    let n = COUNTERS_LEN.load(Relaxed);
    if !p.is_null() && n > 0 {
        // SAFETY: the section is n bytes, written only by instrumented
        // code on this thread, and never while we hold the slice.
        return unsafe { std::slice::from_raw_parts_mut(p, n) };
    }
    let n = (GUARDS.load(Relaxed) as usize + 1).min(MAP_LEN);
    // SAFETY: AtomicU8 has the layout of u8; single thread, as above.
    unsafe { std::slice::from_raw_parts_mut(MAP.as_ptr() as *mut u8, n) }
}

/// "inline-8bit-counters" or "trace-pc-guard" (or "none": not built
/// with coverage).
pub fn mode() -> &'static str {
    if COUNTERS_LEN.load(Relaxed) > 0 {
        "inline-8bit-counters"
    } else if GUARDS.load(Relaxed) > 0 {
        "trace-pc-guard"
    } else {
        "none"
    }
}

// ---- comparisons ---------------------------------------------------

/// The operands of recent comparisons that came out unequal, like
/// libFuzzer's "table of recent compares": when rnet compares a field
/// with 0x0806 or with its own ISN plus one, the mutator can try writing
/// the other operand into the input.
pub const TORC_LEN: usize = 512;
static TORC_A: [AtomicU64; TORC_LEN] = [const { AtomicU64::new(0) }; TORC_LEN];
static TORC_B: [AtomicU64; TORC_LEN] = [const { AtomicU64::new(0) }; TORC_LEN];
static TORC_W: [AtomicU8; TORC_LEN] = [const { AtomicU8::new(0) }; TORC_LEN];
static TORC_AT: AtomicUsize = AtomicUsize::new(0);
/// Set while the target runs: comparisons in the fuzzer itself are not
/// interesting (and this crate is not instrumented anyway).
pub static TRACING: AtomicBool = AtomicBool::new(false);

#[inline(always)]
fn note(a: u64, b: u64, width: u8) {
    if a == b || !TRACING.load(Relaxed) {
        return;
    }
    let i = TORC_AT.load(Relaxed);
    TORC_AT.store(i.wrapping_add(1), Relaxed);
    let i = i % TORC_LEN;
    TORC_A[i].store(a, Relaxed);
    TORC_B[i].store(b, Relaxed);
    TORC_W[i].store(width, Relaxed);
}

/// Entry `i` of the table: (a, b, width in bytes), or None if empty.
pub fn torc(i: usize) -> Option<(u64, u64, u8)> {
    let i = i % TORC_LEN;
    let w = TORC_W[i].load(Relaxed);
    (w != 0).then(|| (TORC_A[i].load(Relaxed), TORC_B[i].load(Relaxed), w))
}

// One-byte comparisons are cheap for a mutator to hit by chance.
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp1(_: u8, _: u8) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp1(_: u8, _: u8) {}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp2(a: u16, b: u16) {
    note(a.into(), b.into(), 2);
}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp2(a: u16, b: u16) {
    note(a.into(), b.into(), 2);
}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp4(a: u32, b: u32) {
    note(a.into(), b.into(), 4);
}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp4(a: u32, b: u32) {
    note(a.into(), b.into(), 4);
}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp8(a: u64, b: u64) {
    note(a, b, 8);
}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp8(a: u64, b: u64) {
    note(a, b, 8);
}

static SWITCHES: AtomicUsize = AtomicUsize::new(0);

/// A `match` on an integer. `cases[0]` is the number of cases,
/// `cases[1]` the width in bits, then the case values.
///
/// # Safety
/// `cases` is the table the compiler emitted for this switch.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_trace_switch(
    v: u64,
    cases: *const u64,
) {
    // SAFETY: the compiler's table holds 2 + cases[0] entries.
    let (n, bits) = unsafe { (*cases, *cases.add(1)) };
    if n == 0 || bits < 16 {
        return;
    }
    // One case per call, a different one each time.
    let k = SWITCHES.load(Relaxed);
    SWITCHES.store(k.wrapping_add(1), Relaxed);
    // SAFETY: index 2 + (k % n) is inside the table.
    let c = unsafe { *cases.add(2 + (k as u64 % n) as usize) };
    note(v, c, (bits / 8) as u8);
}

// Emitted with level 4 and with the PC table; we need neither.
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_pc_indir(_: usize) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_pcs_init(_: *const usize, _: *const usize) {}
