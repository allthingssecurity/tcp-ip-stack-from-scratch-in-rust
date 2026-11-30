//! Route (a): libFuzzer drives the targets. `RNET_TARGET` names the
//! target, `RNET_CRASHES` the folder for crashing inputs. Panics are
//! caught here, as in rfuzz, so both engines see the same oracle and a
//! crash does not end the run.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rnet_fuzz::crash::{self, Crashes};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

struct State {
    target: String,
    crashes: Mutex<Crashes>,
    started: Instant,
}

static STATE: OnceLock<State> = OnceLock::new();

fn state() -> &'static State {
    STATE.get_or_init(|| {
        // libfuzzer-sys's hook aborts on a panic; ours only records it.
        crash::install_hook();
        let target = std::env::var("RNET_TARGET").unwrap_or_default();
        assert!(rnet_fuzz::TARGETS.contains(&target.as_str()), "RNET_TARGET");
        let dir = std::env::var_os("RNET_CRASHES").map(Into::into);
        State {
            target,
            crashes: Mutex::new(Crashes::new(dir)),
            started: Instant::now(),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let s = state();
    if let Some(c) = crash::run_catch(&s.target, data)
        && let Ok(mut cr) = s.crashes.lock()
        && cr.record(&s.target, data, &c)
    {
        let t = s.started.elapsed().as_secs_f64();
        let first = c.msg.lines().next().unwrap_or("");
        println!("NEW BUG at {t:.1}s: {} {first}", c.sig);
    }
});
