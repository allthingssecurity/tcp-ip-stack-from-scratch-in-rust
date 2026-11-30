//! udpbench: measures a UDP echo server the way a client sees it.
//!
//! `udpbench ping ADDR:PORT` keeps WINDOW requests in flight for SECS
//! seconds (closed loop: each reply lets the next request go) and prints
//! the request rate and the round-trip times. With a window of 1 it
//! measures latency; with a larger one, how many requests per second the
//! server answers. `udpbench serve PORT` is the kernel's own UDP echo
//! server, the baseline.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const USAGE: &str = "usage: udpbench ping ADDR:PORT [-d SECS] [-w WINDOW] \
[-s SIZE] [-t TIMEOUT_MS]
       udpbench serve PORT [-d SECS]";

struct Opts {
    secs: u64,
    window: usize,
    size: usize,
    timeout: Duration,
}

fn opts(rest: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        secs: 5,
        window: 1,
        size: 64,
        timeout: Duration::from_millis(200),
    };
    let mut it = rest.iter();
    while let Some(f) = it.next() {
        let v: u64 = it
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or(format!("{f} needs a number"))?;
        match f.as_str() {
            "-d" => o.secs = v,
            "-w" => o.window = (v as usize).clamp(1, 4096),
            "-s" => o.size = (v as usize).clamp(16, 1400),
            "-t" => o.timeout = Duration::from_millis(v.max(1)),
            _ => return Err(format!("unknown option {f}")),
        }
    }
    Ok(o)
}

fn serve(port: u16, o: &Opts) -> std::io::Result<()> {
    let s = UdpSocket::bind(("0.0.0.0", port))?;
    s.set_read_timeout(Some(Duration::from_millis(200)))?;
    println!("udpbench: kernel UDP echo on port {port} for {} s", o.secs);
    let end = Instant::now() + Duration::from_secs(o.secs);
    let mut buf = [0u8; 2048];
    let mut n = 0u64;
    while Instant::now() < end {
        match s.recv_from(&mut buf) {
            Ok((len, from)) => {
                s.send_to(&buf[..len], from)?;
                n += 1;
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock) => {}
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut) => {}
            Err(e) => return Err(e),
        }
    }
    println!("udpbench: echoed {n} datagrams");
    Ok(())
}

fn pct(sorted: &[u64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i] as f64 / 1000.0
}

fn ping(to: SocketAddr, o: &Opts) -> std::io::Result<()> {
    let s = UdpSocket::bind("0.0.0.0:0")?;
    s.connect(to)?;
    s.set_read_timeout(Some(o.timeout))?;
    let mut out = vec![0u8; o.size];
    let mut buf = [0u8; 2048];
    let mut in_flight: HashMap<u64, Instant> = HashMap::new();
    let mut rtts: Vec<u64> = Vec::new();
    let (mut seq, mut lost, mut stray) = (0u64, 0u64, 0u64);
    let start = Instant::now();
    let end = start + Duration::from_secs(o.secs);
    let mut send = |seq: &mut u64, m: &mut HashMap<u64, Instant>| {
        out[..8].copy_from_slice(&seq.to_be_bytes());
        m.insert(*seq, Instant::now());
        *seq += 1;
        s.send(&out)
    };
    while Instant::now() < end {
        while in_flight.len() < o.window {
            send(&mut seq, &mut in_flight)?;
        }
        match s.recv(&mut buf) {
            Ok(n) if n >= 8 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(&buf[..8]);
                match in_flight.remove(&u64::from_be_bytes(b)) {
                    Some(t) => rtts.push(t.elapsed().as_nanos() as u64),
                    None => stray += 1,
                }
            }
            Ok(_) => stray += 1,
            // A whole timeout with no reply: count what is out as lost
            // and start a new window.
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) =>
            {
                lost += in_flight.len() as u64;
                in_flight.clear();
            }
            // ICMP port unreachable for an earlier request.
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
    let secs = start.elapsed().as_secs_f64();
    rtts.sort_unstable();
    println!(
        "udpbench: {to} {}-byte requests, window {}, {secs:.2} s: \
         sent {seq} received {} lost {lost} stray {stray}",
        o.size,
        o.window,
        rtts.len()
    );
    println!(
        "udpbench: {:.0} req/s, rtt us p50 {:.1} p90 {:.1} p99 {:.1} \
         p999 {:.1} max {:.1}",
        rtts.len() as f64 / secs,
        pct(&rtts, 0.5),
        pct(&rtts, 0.9),
        pct(&rtts, 0.99),
        pct(&rtts, 0.999),
        pct(&rtts, 1.0)
    );
    Ok(())
}

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let r = match a.first().map(String::as_str) {
        Some("ping") if a.len() >= 2 => match (a[1].parse(), opts(&a[2..])) {
            (Ok(to), Ok(o)) => ping(to, &o).map_err(|e| e.to_string()),
            (Err(_), _) => Err(format!("bad address {}", a[1])),
            (_, Err(e)) => Err(e),
        },
        Some("serve") if a.len() >= 2 => match (a[1].parse(), opts(&a[2..])) {
            (Ok(port), Ok(o)) => serve(port, &o).map_err(|e| e.to_string()),
            (Err(_), _) => Err(format!("bad port {}", a[1])),
            (_, Err(e)) => Err(e),
        },
        _ => Err(USAGE.to_string()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("udpbench: {e}");
            ExitCode::FAILURE
        }
    }
}
