//! rsim: chapter 18's long seeded runs. Each seed is one simulated
//! connection between two rnet stacks in virtual time, with switches,
//! faults and application behaviour all drawn from the seed
//! (`rnet::sim::seeded`), checked after every step. A failure names its
//! seed; `rsim --seed N --dump` replays exactly that run and prints every
//! frame.
//!
//!   rsim [--seeds A..B] [--faults SPEC|random] [--secs S] [-q]
//!   rsim --seed N [--dump]

use rnet::sim::Faults;
use rnet::sim::seeded::{self, Plan};
use rnet::time::Duration;
use std::process::ExitCode;

const USAGE: &str = "usage: rsim [options]
  --seeds A..B      the seeds to run (default 1..100)
  --seed N          one seed (prints its plan)
  --faults SPEC     loss=2%,dup=1%,reorder=5%,delay=3ms,corrupt=1%, or
                    none; default random (drawn from each seed)
  --secs S          virtual time each run may take (default 900)
  --server-waits    the server closes only after the client (HTTP-like)
  --dump            print every frame of the run (with --seed)
  -q                print failures and the summary only";

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let mut args = std::env::args().skip(1);
    let (mut lo, mut hi) = (1u64, 100u64);
    let mut faults: Option<Faults> = None;
    let (mut secs, mut dump, mut quiet, mut one) = (900, false, false, false);
    let mut waits = false;
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_default();
        match a.as_str() {
            "--seeds" => {
                let v = val();
                let (a, b) = v.split_once("..").unwrap_or((&v, &v));
                lo = a.parse().unwrap_or(1);
                hi = b.parse().unwrap_or(lo);
            }
            "--seed" => {
                lo = val().parse().unwrap_or(1);
                hi = lo;
                one = true;
            }
            "--faults" => {
                let v = val();
                if v != "random" {
                    match Faults::parse(&v) {
                        Ok(f) => faults = Some(f),
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::from(2);
                        }
                    }
                }
            }
            "--secs" => secs = val().parse().unwrap_or(900),
            "--dump" => dump = true,
            "--server-waits" => waits = true,
            "-q" => quiet = true,
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let start = std::time::Instant::now();
    let (mut pass, mut fail) = (0u64, Vec::new());
    let (mut vt, mut frames, mut bytes) = (Duration::ZERO, 0u64, 0usize);
    for seed in lo..=hi {
        let mut plan = Plan::random(seed, faults);
        plan.server_waits |= waits;
        if one {
            println!("seed {seed}:\n{}", plan.describe());
        }
        let mut out = |c: &rnet::sim::Captured| {
            if dump {
                println!("{}", seeded::dump_line(c));
            }
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            seeded::run(&plan, Duration::from_secs(secs), 30, &mut out)
        }));
        match r {
            Ok(Ok(rep)) => {
                pass += 1;
                vt += rep.virtual_time;
                frames += rep.frames;
                bytes += rep.bytes;
                if !quiet {
                    println!(
                        "seed {seed}: PASS {:.3} s virtual, {} frames, {} \
                         bytes, {} retransmissions, {} timeouts",
                        rep.virtual_time.as_secs_f64(),
                        rep.frames,
                        rep.bytes,
                        rep.retransmits,
                        rep.timeouts
                    );
                }
            }
            Ok(Err(e)) => {
                println!("seed {seed}: FAIL {e}");
                if !one {
                    println!("{}", plan.describe());
                }
                fail.push(seed);
            }
            Err(p) => {
                let msg = p
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                println!("seed {seed}: PANIC {msg}\n{}", plan.describe());
                fail.push(seed);
            }
        }
    }
    println!(
        "seeds {lo}..{hi}: {pass} passed, {} failed {:?}; {:.0} s of \
         virtual time, {frames} frames, {bytes} bytes, in {:.1} s",
        fail.len(),
        fail,
        vt.as_secs_f64(),
        start.elapsed().as_secs_f64()
    );
    if fail.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
