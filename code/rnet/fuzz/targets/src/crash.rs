//! Catching panics and telling them apart. Each engine runs a target
//! through `run_catch`, so a panic ends one input, not the fuzzer; the
//! panic's source location is its signature, and two inputs with the
//! same signature count as one bug.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;

thread_local! {
    static LAST: RefCell<Option<Crash>> = const { RefCell::new(None) };
    static CATCHING: Cell<bool> = const { Cell::new(false) };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    /// `rnet/src/tcp/tcb.rs:412`: where the panic happened.
    pub sig: String,
    pub msg: String,
}

/// `/home/user/code/rnet/src/stack.rs` -> `rnet/src/stack.rs`.
fn short(file: &str) -> String {
    let parts: Vec<&str> = file.split('/').collect();
    match parts.iter().position(|p| *p == "src") {
        Some(i) if i > 0 => parts[i - 1..].join("/"),
        _ => file.to_string(),
    }
}

/// Replaces the panic hook (libFuzzer's aborts the process) with one that
/// only remembers what happened, quietly.
pub fn install_hook() {
    panic::set_hook(Box::new(|info| {
        let mut sig = match info.location() {
            Some(l) => format!("{}:{}", short(l.file()), l.line()),
            None => "unknown".into(),
        };
        // A panic inside the standard library (a slice copy of the wrong
        // length, say) is named after the first frame in rnet instead.
        if !sig.starts_with("rnet/") && !sig.starts_with("targets/") {
            let bt = std::backtrace::Backtrace::force_capture().to_string();
            let frame = bt
                .lines()
                .filter_map(|l| l.trim().strip_prefix("at "))
                .find(|l| l.contains("/rnet/src/"));
            if let Some(f) = frame {
                let mut parts = f.rsplitn(3, ':');
                let (_col, line) = (parts.next(), parts.next());
                if let (Some(line), Some(file)) = (line, parts.next()) {
                    sig = format!("{}:{line}", short(file));
                }
            }
        }
        let p = info.payload();
        let msg = p
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| p.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        if !CATCHING.with(|c| c.get()) {
            // Not a target's panic: the fuzzer's own. Say so.
            eprintln!("panic at {sig}: {msg}");
        }
        LAST.with(|l| *l.borrow_mut() = Some(Crash { sig, msg }));
    }));
}

/// Runs the target; `Some` if it panicked.
pub fn run_catch(target: &str, data: &[u8]) -> Option<Crash> {
    catch(|| crate::run(target, data))
}

/// Runs `f`; `Some` if it panicked.
pub fn catch(f: impl FnOnce()) -> Option<Crash> {
    let outer = CATCHING.with(|c| c.replace(true));
    let r = panic::catch_unwind(AssertUnwindSafe(f));
    CATCHING.with(|c| c.set(outer));
    match r {
        Ok(()) => None,
        Err(_) => Some(LAST.with(|l| l.borrow_mut().take()).unwrap_or(Crash {
            sig: "unknown".into(),
            msg: String::new(),
        })),
    }
}

/// The crashes one run has found, one file per signature.
#[derive(Debug, Default)]
pub struct Crashes {
    dir: Option<PathBuf>,
    /// Signature -> (inputs that hit it, message).
    pub seen: HashMap<String, (u64, String)>,
}

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

impl Crashes {
    pub fn new(dir: Option<PathBuf>) -> Crashes {
        if let Some(d) = &dir {
            let _ = std::fs::create_dir_all(d);
        }
        Crashes {
            dir,
            seen: HashMap::new(),
        }
    }

    /// Counts the crash; saves the input if its signature is new. Returns
    /// true for a new signature.
    pub fn record(&mut self, target: &str, data: &[u8], c: &Crash) -> bool {
        let e = self.seen.entry(c.sig.clone()).or_insert((0, c.msg.clone()));
        e.0 += 1;
        if e.0 > 1 {
            return false;
        }
        if let Some(d) = &self.dir {
            let name = format!("{target}-{:016x}", fnv(c.sig.as_bytes()));
            let _ = std::fs::write(d.join(&name), data);
            let text = format!("{}\n{}\n", c.sig, c.msg);
            let _ = std::fs::write(d.join(name + ".txt"), text);
        }
        true
    }

    /// `sig (count): message` per bug, sorted.
    pub fn summary(&self) -> String {
        let mut v: Vec<_> = self.seen.iter().collect();
        v.sort();
        let mut s = String::new();
        for (sig, (n, msg)) in v {
            let first = msg.lines().next().unwrap_or("");
            let _ = writeln!(s, "  {sig} ({n}x): {first}");
        }
        s
    }
}
