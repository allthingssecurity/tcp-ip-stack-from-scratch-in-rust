//! rdrill: chapter 18's packetdrill-style script runner. It runs each
//! script against rnet in virtual time (`--target rnet`, the default) or
//! against the Linux kernel's stack through tap0 (`--target linux`), and
//! prints every line with the time it happened and, for expected
//! segments, what the stack really sent.
//!
//!   rdrill [options] SCRIPT...
//!   rdrill sysctls SCRIPT      the sysctls a Linux run of SCRIPT needs

mod linux;

use rnet::sim::script::{self, RnetTarget, Script, Target};
use std::process::ExitCode;

const USAGE: &str = "usage: rdrill [options] SCRIPT...
       rdrill sysctls SCRIPT
options:
  --target rnet|linux   the stack under test (default rnet)
  --tcp K=V,...         more rnet switches, after the script's %option
  --tap NAME            the TAP device for --target linux (default tap0)
  --peer-port N         the script's own port (default 40000)
  --tolerance T         slack for every time (default: the script's, 10ms)";

/// The kernel's settings for the `%option` keys it has a sysctl for,
/// starting from Linux's defaults; the rest are rnet-only.
fn sysctls(s: &Script) -> (Vec<(String, String)>, Vec<String>) {
    let mut v: Vec<(String, String)> = [
        ("net.ipv4.tcp_sack", "1"),
        ("net.ipv4.tcp_timestamps", "1"),
        ("net.ipv4.tcp_window_scaling", "1"),
        ("net.ipv4.tcp_congestion_control", "cubic"),
    ]
    .iter()
    .map(|(k, x)| (k.to_string(), x.to_string()))
    .collect();
    let mut set = |k: &str, x: &str| {
        if let Some(e) = v.iter_mut().find(|e| e.0 == k) {
            e.1 = x.to_string();
        }
    };
    let mut rnet_only = Vec::new();
    for o in &s.options {
        let (k, x) = o.split_once('=').unwrap_or((o, ""));
        let on = if matches!(x, "off" | "0" | "no") {
            "0"
        } else {
            "1"
        };
        match k {
            "sack" => set("net.ipv4.tcp_sack", on),
            "timestamps" => set("net.ipv4.tcp_timestamps", on),
            "window_scale" => set("net.ipv4.tcp_window_scaling", on),
            "cc" if x == "newreno" || x == "reno" => {
                set("net.ipv4.tcp_congestion_control", "reno")
            }
            "cc" if x == "cubic" => {
                set("net.ipv4.tcp_congestion_control", "cubic")
            }
            _ => rnet_only.push(o.clone()),
        }
    }
    (v, rnet_only)
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let mut args = std::env::args().skip(1);
    let (mut target, mut tap) = ("rnet".to_string(), "tap0".to_string());
    let mut tcp = None;
    let (mut peer_port, mut tol) = (40000u16, None);
    let mut files = Vec::new();
    let mut sysctl_mode = false;
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_default();
        match a.as_str() {
            "--target" => target = val(),
            "--tcp" => tcp = Some(val()),
            "--tap" => tap = val(),
            "--peer-port" => peer_port = val().parse().unwrap_or(40000),
            "--tolerance" => tol = script::dur(&val()).ok(),
            "sysctls" if files.is_empty() => sysctl_mode = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            _ if a.starts_with('-') => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
            _ => files.push(a),
        }
    }
    if files.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let mut failed = 0;
    for f in &files {
        let parsed = std::fs::read_to_string(f)
            .map_err(|e| e.to_string())
            .and_then(|t| Script::parse(&t));
        let mut s = match parsed {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{f}: {e}");
                return ExitCode::from(2);
            }
        };
        if sysctl_mode {
            let (v, _) = sysctls(&s);
            for (k, x) in v {
                println!("{k}={x}");
            }
            continue;
        }
        if let Some(t) = tol {
            s.tolerance = t;
        }
        let name = f.rsplit('/').next().unwrap_or(f);
        let out = if target == "linux" {
            let (want, rnet_only) = sysctls(&s);
            if let Err(e) = linux::check_sysctls(&want) {
                eprintln!("{name}: {e}");
                return ExitCode::from(2);
            }
            let mut t = match linux::LinuxTarget::open(&tap) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{tap}: {e}");
                    return ExitCode::from(2);
                }
            };
            println!("== {name} against {}", t.name());
            if !rnet_only.is_empty() {
                let o = rnet_only.join(",");
                println!("   (rnet-only options, not set on Linux: {o})");
            }
            script::run(&s, &mut t, peer_port)
        } else {
            let mut opts = s.options.clone();
            opts.extend(tcp.iter().cloned());
            let cfg = match RnetTarget::config(&opts) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{name}: {e}");
                    return ExitCode::from(2);
                }
            };
            let mut t = RnetTarget::new(cfg);
            println!("== {name} against rnet (virtual time)");
            script::run(&s, &mut t, peer_port)
        };
        print!("{}", out.text());
        if !out.passed() {
            failed += 1;
        }
    }
    if failed > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
