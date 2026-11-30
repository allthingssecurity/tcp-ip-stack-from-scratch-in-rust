//! rfuzz: a coverage-guided fuzzer in a few hundred lines of Rust, on
//! LLVM's SanitizerCoverage, built by Ubuntu's stable rustc (no nightly,
//! no RUSTC_BOOTSTRAP, no crates). The loop is AFL's: take an input from
//! the corpus, mutate it, run it, keep it if it reached an edge (or an
//! edge count) no input reached before.
//!
//! Usage: rfuzz MODE TARGET [--secs N] [--seed N] [--n N] [--corpus DIR]
//!        [--crashes DIR] [--hostile] [PATH...]
//!   fuzz   route (b): coverage-guided; PATHs are seed files or folders
//!   gen    route (c): the structure-aware generator, no guidance (the
//!          coverage it reaches is still counted when built with it)
//!   cov    count the edges the inputs in PATHs reach
//!   run    run one input (PATH); for `stack`, print every frame
//!   min    shrink a crashing input (PATH) to OUT (the second PATH)
//!   seeds  write --n generated inputs into the folder PATH
//!   soak   one stack, --n generated frames, live heap as it goes

mod generate;
mod mutate;
mod sancov;

use generate::Gen;
use mutate::Rand;
use rnet_fuzz::crash::{self, Crash, Crashes};
use rnet_fuzz::{alloc, stack};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Args {
    mode: String,
    target: String,
    secs: u64,
    seed: u64,
    n: usize,
    corpus: Option<PathBuf>,
    crashes: Option<PathBuf>,
    hostile: bool,
    paths: Vec<PathBuf>,
}

fn args() -> Args {
    let mut a = Args {
        secs: 60,
        seed: 1,
        n: 16,
        ..Args::default()
    };
    let mut it = std::env::args().skip(1);
    let num = |it: &mut dyn Iterator<Item = String>, f: &str| -> u64 {
        let v = it.next().unwrap_or_else(|| die(&format!("{f}: value")));
        v.parse().unwrap_or_else(|_| die(&format!("{f}: number")))
    };
    while let Some(x) = it.next() {
        match x.as_str() {
            "--secs" => a.secs = num(&mut it, "--secs"),
            "--seed" => a.seed = num(&mut it, "--seed"),
            "--n" => a.n = num(&mut it, "--n") as usize,
            "--corpus" => a.corpus = it.next().map(PathBuf::from),
            "--crashes" => a.crashes = it.next().map(PathBuf::from),
            "--hostile" => a.hostile = true,
            _ if a.mode.is_empty() => a.mode = x,
            _ if a.target.is_empty() => a.target = x,
            _ => a.paths.push(PathBuf::from(x)),
        }
    }
    if a.mode != "soak" && !rnet_fuzz::TARGETS.contains(&a.target.as_str()) {
        die(&format!("targets: {}", rnet_fuzz::TARGETS.join(" ")));
    }
    a
}

fn die(msg: &str) -> ! {
    eprintln!("rfuzz: {msg}");
    std::process::exit(2)
}

/// Every file named, or found directly in a folder named.
fn files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for p in paths {
        match std::fs::read_dir(p) {
            Ok(d) => {
                let mut f: Vec<PathBuf> = d
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.is_file())
                    .filter(|p| p.extension().is_none_or(|e| e != "txt"))
                    .collect();
                f.sort();
                v.extend(f);
            }
            Err(_) => v.push(p.clone()),
        }
    }
    v
}

// ---- coverage ------------------------------------------------------

/// AFL's buckets: an edge taken 1, 2, 3, 4-7, ... times is a different
/// behaviour, so a loop that runs longer counts as new.
fn bucket(c: u8) -> u8 {
    match c {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        _ => 128,
    }
}

/// What every input so far has reached: one byte of bucket bits per edge.
struct Cov {
    seen: Vec<u8>,
    edges: usize,
}

impl Cov {
    fn new() -> Cov {
        Cov {
            seen: vec![0; sancov::counters().len()],
            edges: 0,
        }
    }

    fn reset() {
        sancov::counters().fill(0);
    }

    /// Folds the counters of the last run in; true if anything was new.
    fn update(&mut self) -> bool {
        let c = sancov::counters();
        let mut new = false;
        let mut fold = |at: usize, x: u8| {
            let b = bucket(x);
            let s = &mut self.seen[at];
            if b & !*s != 0 {
                if *s == 0 {
                    self.edges += 1;
                }
                *s |= b;
                new = true;
            }
        };
        // Most edges are not taken: skip zeros eight at a time.
        let words = c.chunks_exact(8);
        let tail = words.remainder();
        for (i, w) in words.enumerate() {
            if u64::from_ne_bytes(w.try_into().expect("8")) != 0 {
                for (j, &x) in w.iter().enumerate().filter(|e| *e.1 != 0) {
                    fold(i * 8 + j, x);
                }
            }
        }
        let base = c.len() - tail.len();
        for (j, &x) in tail.iter().enumerate().filter(|e| *e.1 != 0) {
            fold(base + j, x);
        }
        new
    }
}

// ---- the hang watchdog ---------------------------------------------

static EXECS: AtomicU64 = AtomicU64::new(0);
static IN_TARGET: AtomicBool = AtomicBool::new(false);
static CURRENT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// An input that runs for 10 s is a bug too (a loop that never ends):
/// save it and stop, since the stuck thread cannot be interrupted.
fn watchdog(target: String, dir: Option<PathBuf>) {
    std::thread::spawn(move || {
        let (mut last, mut stuck) = (u64::MAX, 0);
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let n = EXECS.load(Relaxed);
            stuck = if n == last && IN_TARGET.load(Relaxed) {
                stuck + 1
            } else {
                0
            };
            last = n;
            if stuck >= 10 {
                let input =
                    CURRENT.lock().map(|v| v.clone()).unwrap_or_default();
                if let Some(d) = &dir {
                    let _ = std::fs::write(
                        d.join(format!("{target}-hang")),
                        &input,
                    );
                }
                println!(
                    "HANG: one input ran for 10 s ({} bytes)",
                    input.len()
                );
                std::process::exit(3);
            }
        }
    });
}

// ---- the fuzzer ----------------------------------------------------

struct Fuzzer {
    target: String,
    max_len: usize,
    corpus: Vec<Vec<u8>>,
    corpus_dir: Option<PathBuf>,
    cov: Cov,
    crashes: Crashes,
    r: Rand,
    execs: u64,
    started: Instant,
}

impl Fuzzer {
    fn new(a: &Args) -> Fuzzer {
        if let Some(d) = &a.corpus {
            let _ = std::fs::create_dir_all(d);
        }
        Fuzzer {
            target: a.target.clone(),
            max_len: rnet_fuzz::max_len(&a.target),
            corpus: Vec::new(),
            corpus_dir: a.corpus.clone(),
            cov: Cov::new(),
            crashes: Crashes::new(a.crashes.clone()),
            r: Rand::new(a.seed),
            execs: 0,
            started: Instant::now(),
        }
    }

    /// Runs one input; returns (new coverage, the panic if any).
    fn exec(&mut self, input: &[u8]) -> (bool, Option<Crash>) {
        if let Ok(mut c) = CURRENT.lock() {
            c.clear();
            c.extend_from_slice(input);
        }
        Cov::reset();
        IN_TARGET.store(true, Relaxed);
        sancov::TRACING.store(true, Relaxed);
        let c = crash::run_catch(&self.target, input);
        sancov::TRACING.store(false, Relaxed);
        IN_TARGET.store(false, Relaxed);
        self.execs += 1;
        EXECS.store(self.execs, Relaxed);
        (self.cov.update(), c)
    }

    fn found(&mut self, input: &[u8], c: &Crash) {
        if self.crashes.record(&self.target, input, c) {
            let t = self.started.elapsed().as_secs_f64();
            let first = c.msg.lines().next().unwrap_or("");
            println!(
                "NEW BUG at {t:.1}s exec {}: {} {first}",
                self.execs, c.sig
            );
        }
    }

    fn keep(&mut self, input: Vec<u8>) {
        if let Some(d) = &self.corpus_dir {
            let name = format!("id-{:06}", self.corpus.len());
            let _ = std::fs::write(d.join(name), &input);
        }
        self.corpus.push(input);
    }

    fn status(&self, tag: &str) {
        let s = self.started.elapsed().as_secs_f64();
        println!(
            "{tag} {}s execs {} exec/s {:.0} edges {} corpus {} bugs {}",
            s as u64,
            self.execs,
            self.execs as f64 / s.max(1e-9),
            self.cov.edges,
            self.corpus.len(),
            self.crashes.seen.len()
        );
    }

    fn result(&self, engine: &str) {
        let s = self.started.elapsed().as_secs_f64();
        println!(
            "RESULT engine={engine} target={} secs={:.0} execs={} \
             eps={:.0} edges={} total={} corpus={} bugs={} cov={}",
            self.target,
            s,
            self.execs,
            self.execs as f64 / s.max(1e-9),
            self.cov.edges,
            self.cov.seen.len(),
            self.corpus.len(),
            self.crashes.seen.len(),
            sancov::mode()
        );
        print!("{}", self.crashes.summary());
    }

    /// Route (b).
    fn fuzz(&mut self, seeds: &[PathBuf], secs: u64) {
        for f in files(seeds) {
            let Ok(mut input) = std::fs::read(&f) else {
                continue;
            };
            // Seeds obey the length limit too, as libFuzzer's do.
            input.truncate(self.max_len);
            let (new, c) = self.exec(&input);
            match c {
                Some(c) => self.found(&input, &c),
                None if new => self.keep(input),
                None => {}
            }
        }
        if self.corpus.is_empty() {
            self.keep(Vec::new());
        }
        self.status("seeded");
        let deadline = Duration::from_secs(secs);
        let mut next_status = 10;
        loop {
            if self.execs.is_multiple_of(256) {
                let t = self.started.elapsed();
                if t >= deadline {
                    break;
                }
                if t.as_secs() >= next_status {
                    self.status("#");
                    next_status += 10;
                }
            }
            let i = self.r.below(self.corpus.len());
            let j = self.r.below(self.corpus.len());
            let mut child = self.corpus[i].clone();
            let other = std::mem::take(&mut self.corpus[j]);
            mutate::mutate(&mut self.r, &mut child, &other, self.max_len);
            self.corpus[j] = other;
            match self.exec(&child) {
                (_, Some(c)) => self.found(&child, &c),
                (true, None) => self.keep(child),
                _ => {}
            }
        }
        self.result("rfuzz");
    }

    /// Route (c).
    fn generate(&mut self, seed: u64, secs: u64) {
        let mut g = Gen::new(seed);
        let deadline = Duration::from_secs(secs);
        let mut next_status = 10;
        while self.started.elapsed() < deadline {
            Cov::reset();
            IN_TARGET.store(true, Relaxed);
            let (input, c) = if self.target == "stack" {
                let n = 1 + self.r.below(48);
                g.session(n)
            } else {
                let input = g.input(&self.target);
                // The generator's own calls into rnet do not count.
                Cov::reset();
                let c = crash::run_catch(&self.target, &input);
                (input, c)
            };
            IN_TARGET.store(false, Relaxed);
            self.execs += 1;
            EXECS.store(self.execs, Relaxed);
            self.cov.update();
            if let Some(c) = c {
                self.found(&input, &c);
            }
            if self.started.elapsed().as_secs() >= next_status {
                self.status("#");
                next_status += 10;
            }
        }
        self.result("gen");
    }
}

fn read(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap_or_else(|e| die(&format!("{}: {e}", p.display())))
}

/// Shrinks `data` while it still panics with the same signature.
fn minimize(target: &str, data: Vec<u8>) -> Vec<u8> {
    let Some(want) = crash::run_catch(target, &data) else {
        die("the input does not crash");
    };
    let mut cur = data;
    let mut chunk = cur.len().div_ceil(2).max(1);
    let mut tries = 0;
    while tries < 50_000 {
        let mut i = 0;
        let mut shrunk = false;
        while i < cur.len() && tries < 50_000 {
            let mut cand = cur.clone();
            cand.drain(i..(i + chunk).min(cur.len()));
            tries += 1;
            match crash::run_catch(target, &cand) {
                Some(c) if c.sig == want.sig => {
                    cur = cand;
                    shrunk = true;
                }
                _ => i += chunk,
            }
        }
        if !shrunk {
            if chunk == 1 {
                break;
            }
            chunk /= 2;
        }
    }
    println!("{}: {} bytes, {}", want.sig, cur.len(), want.msg);
    cur
}

/// One stack, many frames: does the heap level off?
fn soak(a: &Args) {
    let mut g = Gen::new(a.seed);
    g.hostile = a.hostile;
    let mut crashes = Crashes::new(a.crashes.clone());
    let base = alloc::live();
    let mut r = stack::StackRun::with_out(true);
    let mut peak = 0;
    let start = Instant::now();
    let every = (a.n / 20).max(1);
    for i in 1..=a.n {
        let (ctl, f) = g.record();
        if let Some(c) = crash::catch(|| r.step(ctl, &f)) {
            crashes.record("soak", &f, &c);
            r = stack::StackRun::with_out(true);
        }
        let out = std::mem::take(&mut r.out);
        g.learn(&out);
        let live = alloc::live().saturating_sub(base);
        peak = peak.max(live);
        if i % every == 0 {
            println!(
                "frames {i} t {}s live {live} peak {peak} sockets {} arp {}",
                r.now.micros() / 1_000_000,
                r.st.tcp_sockets().len(),
                r.st.arp_entries(r.now).len()
            );
        }
    }
    let s = start.elapsed().as_secs_f64();
    println!(
        "RESULT engine=soak frames={} secs={s:.0} peak={peak} bugs={}",
        a.n,
        crashes.seen.len()
    );
    print!("{}", crashes.summary());
}

fn main() {
    let a = args();
    crash::install_hook();
    match a.mode.as_str() {
        "fuzz" => {
            watchdog(a.target.clone(), a.crashes.clone());
            Fuzzer::new(&a).fuzz(&a.paths, a.secs);
        }
        "gen" => {
            watchdog(a.target.clone(), a.crashes.clone());
            Fuzzer::new(&a).generate(a.seed, a.secs);
        }
        "cov" => {
            let mut f = Fuzzer::new(&a);
            let list = files(&a.paths);
            for p in &list {
                let input = read(p);
                if let (_, Some(c)) = f.exec(&input) {
                    f.crashes.record(&a.target, &input, &c);
                }
            }
            println!(
                "COV target={} files={} edges={} total={} bugs={} cov={}",
                a.target,
                list.len(),
                f.cov.edges,
                f.cov.seen.len(),
                f.crashes.seen.len(),
                sancov::mode()
            );
        }
        "run" => {
            let p = a.paths.first().unwrap_or_else(|| die("run: no input"));
            let data = read(p);
            if a.target == "stack" {
                print!("{}", stack::explain(&data));
            }
            match crash::run_catch(&a.target, &data) {
                Some(c) => println!("PANIC {}: {}", c.sig, c.msg),
                None => println!("no panic"),
            }
        }
        "min" => {
            let (Some(i), Some(o)) = (a.paths.first(), a.paths.get(1)) else {
                die("min: IN OUT");
            };
            let small = minimize(&a.target, read(i));
            std::fs::write(o, small).unwrap_or_else(|e| die(&e.to_string()));
        }
        "seeds" => {
            let d = a.paths.first().unwrap_or_else(|| die("seeds: DIR"));
            let _ = std::fs::create_dir_all(d);
            let mut g = Gen::new(a.seed);
            for i in 0..a.n {
                let input = g.input(&a.target);
                let _ = std::fs::write(d.join(format!("seed-{i:03}")), input);
            }
        }
        "soak" => soak(&a),
        m => die(&format!("unknown mode {m}")),
    }
}
