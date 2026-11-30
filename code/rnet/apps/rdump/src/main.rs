//! rdump: attach to a TAP device and print every frame the kernel sends
//! to it, decoded the way tcpdump would, optionally with the bytes.
//! No stack runs: nothing is answered. Chapter 2's first program.

use rnet::dev::{self, Device, Tap};
use rnet::run::Clock;
use rnet::trace::{self, Detail};
use std::os::fd::AsRawFd;
use std::process::ExitCode;

const USAGE: &str = "usage: rdump [-i DEV] [-c COUNT] [-e] [-v] [-x]
  -i DEV    TAP device (tap0)
  -c COUNT  stop after COUNT frames
  -e        print the Ethernet header (like tcpdump -e)
  -v        print the IP header fields (like tcpdump -v)
  -x        print each frame's bytes in hex (like tcpdump -xx)";

/// The bytes in tcpdump's -xx layout: 16 per line, in groups of two.
fn hex(frame: &[u8]) -> String {
    let mut out = String::new();
    for (i, row) in frame.chunks(16).enumerate() {
        out.push_str(&format!("\t0x{:04x}:  ", i * 16));
        for pair in row.chunks(2) {
            for b in pair {
                out.push_str(&format!("{b:02x}"));
            }
            out.push(' ');
        }
        out.truncate(out.trim_end().len());
        out.push('\n');
    }
    out
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let mut name = "tap0".to_string();
    let mut count = u64::MAX;
    let mut d = Detail::default();
    let mut bytes = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-i" => name = args.next().unwrap_or_default(),
            "-c" => match args.next().and_then(|c| c.parse().ok()) {
                Some(c) => count = c,
                None => {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            },
            "-e" => d.link = true,
            "-v" => d.verbose = true,
            "-x" => bytes = true,
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let mut tap = match Tap::open(&name, 1500) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("rdump: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("rdump: attached to {name}");
    let clock = Clock::new();
    let mut seen = 0;
    while seen < count {
        if let Err(e) = dev::wait_readable(tap.as_raw_fd(), None) {
            eprintln!("rdump: poll: {e}");
            return ExitCode::FAILURE;
        }
        let budget = usize::try_from(count - seen).unwrap_or(usize::MAX);
        let r = tap.recv(budget, &mut |frame, _tx| {
            let t = clock.wall(clock.now());
            println!("{t} {}", trace::describe(frame, d));
            if bytes {
                print!("{}", hex(frame));
            }
        });
        match r {
            Ok(n) => seen += n as u64,
            Err(e) => {
                eprintln!("rdump: read: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    #[test]
    fn hex_like_tcpdump() {
        let f: Vec<u8> = (0..18).collect();
        assert_eq!(
            super::hex(&f),
            "\t0x0000:  0001 0203 0405 0607 0809 0a0b 0c0d 0e0f\n\
             \t0x0010:  1011\n"
        );
    }
}
