//! rping: ping from rnet. With a target it sends echo requests and prints
//! the replies the way Linux's ping does; without one it only answers
//! (ARP and ping) for as long as `-w` says. Either way the stack answers
//! the kernel's pings while it runs.

use rnet::run::{self, Clock, NetArgs, Step};
use rnet::time::{Duration, Instant};
use rnet::{Error, IcmpEvent, IcmpHandle, Ipv4Addr, Stack};
use std::collections::HashSet;
use std::process::ExitCode;

const USAGE: &str = "usage: rping [options] [TARGET]
  -c COUNT     stop after COUNT requests (default: until -w, or 4)
  -s SIZE      data bytes per request (56)
  -t TTL       IP time to live of our requests (64)
  -I MS        interval between requests (1000)
  -W SECS      wait this long for the last reply (2)
  -w SECS      stop after SECS seconds (no TARGET: answer for SECS)
without TARGET, rping only answers ARP and ping.
rnet options:";

struct Opts {
    target: Option<Ipv4Addr>,
    count: Option<u16>,
    size: usize,
    ttl: Option<u8>,
    interval: Duration,
    linger: Duration,
    deadline: Option<Duration>,
}

fn parse(rest: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        target: None,
        count: None,
        size: 56,
        ttl: None,
        interval: Duration::from_secs(1),
        linger: Duration::from_secs(2),
        deadline: None,
    };
    let mut it = rest.iter();
    let num = |v: Option<&String>, f: &str| -> Result<u64, String> {
        v.and_then(|v| v.parse().ok())
            .ok_or_else(|| format!("{f} needs a number"))
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "-c" => o.count = Some(num(it.next(), a)?.clamp(1, 65535) as u16),
            "-s" => o.size = num(it.next(), a)?.min(65507) as usize,
            "-t" => o.ttl = Some(num(it.next(), a)?.clamp(1, 255) as u8),
            "-I" => o.interval = Duration::from_millis(num(it.next(), a)?),
            "-W" => o.linger = Duration::from_secs(num(it.next(), a)?),
            "-w" => o.deadline = Some(Duration::from_secs(num(it.next(), a)?)),
            t if o.target.is_none() && !t.starts_with('-') => {
                o.target =
                    Some(t.parse().map_err(|_| format!("bad target {t}"))?)
            }
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if o.target.is_some() && o.count.is_none() && o.deadline.is_none() {
        o.count = Some(4);
    }
    Ok(o)
}

/// Echo data: our send time (8 bytes), then the byte pattern ping uses
/// (byte i holds i), which lets us check that the data came back intact.
fn payload(size: usize, now: Instant) -> Vec<u8> {
    let mut d: Vec<u8> = (0..size).map(|i| i as u8).collect();
    let t = now.micros().to_be_bytes();
    let n = size.min(8);
    d[..n].copy_from_slice(&t[..n]);
    d
}

fn rtt_of(data: &[u8], now: Instant) -> Option<Duration> {
    let t: [u8; 8] = data.get(..8)?.try_into().ok()?;
    Some(now.since(Instant::from_micros(u64::from_be_bytes(t))))
}

fn intact(data: &[u8], size: usize) -> bool {
    data.len() == size
        && data.iter().enumerate().skip(8).all(|(i, &b)| b == i as u8)
}

fn error_text(e: &Error) -> &'static str {
    match e {
        Error::TimeExceeded { code: 1, .. } => "Frag reassembly time exceeded",
        Error::TimeExceeded { .. } => "Time to live exceeded",
        Error::Unreachable { code: 0, .. } => "Destination Net Unreachable",
        Error::Unreachable { code: 1, .. } => "Destination Host Unreachable",
        Error::Unreachable { code: 3, .. } => "Destination Port Unreachable",
        _ => "Destination Unreachable",
    }
}

struct Pinger {
    h: IcmpHandle,
    target: Ipv4Addr,
    sent: u16,
    next_send: Instant,
    last_send: Instant,
    received: HashSet<u16>,
    errors: u32,
    rtts: Vec<f64>,
}

impl Pinger {
    fn drain(&mut self, stack: &mut Stack, o: &Opts, now: Instant) {
        while let Ok(ev) = stack.icmp_recv(self.h) {
            match ev {
                IcmpEvent::EchoReply {
                    from,
                    seq,
                    ttl,
                    data,
                } => {
                    let dup = !self.received.insert(seq);
                    let ms = rtt_of(&data, now)
                        .map(|d| d.as_micros() as f64 / 1000.0);
                    if !dup && let Some(ms) = ms {
                        self.rtts.push(ms);
                    }
                    let time = ms.map_or(String::new(), |ms| {
                        format!(" time={ms:.3} ms")
                    });
                    let extra = match (dup, intact(&data, o.size)) {
                        (true, _) => " (DUP!)",
                        (false, false) => " (wrong data)",
                        _ => "",
                    };
                    let n = data.len() + 8;
                    print!("{n} bytes from {from}: icmp_seq={seq} ttl={ttl}");
                    println!("{time}{extra}");
                }
                IcmpEvent::Error { from, seq, error } => {
                    self.errors += 1;
                    println!(
                        "From {from} icmp_seq={seq} {}",
                        error_text(&error)
                    );
                }
            }
        }
    }

    fn summary(&self, elapsed: Duration) {
        let got = self.received.len();
        let sent = usize::from(self.sent);
        let lost = (sent - got.min(sent)) * 100;
        let loss = lost.checked_div(sent).unwrap_or(0);
        println!("--- {} ping statistics ---", self.target);
        let errs = if self.errors > 0 {
            format!(", +{} errors", self.errors)
        } else {
            String::new()
        };
        print!("{sent} packets transmitted, {got} received{errs}, ");
        println!("{loss}% packet loss, time {}ms", elapsed.as_millis());
        if !self.rtts.is_empty() {
            let n = self.rtts.len() as f64;
            let min = self.rtts.iter().cloned().fold(f64::MAX, f64::min);
            let max = self.rtts.iter().cloned().fold(0.0, f64::max);
            let avg = self.rtts.iter().sum::<f64>() / n;
            let sq = self.rtts.iter().map(|x| x * x).sum::<f64>() / n;
            let mdev = (sq - avg * avg).max(0.0).sqrt();
            println!(
                "rtt min/avg/max/mdev = {min:.3}/{avg:.3}/{max:.3}/{mdev:.3} ms"
            );
        }
    }
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let args = match run::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("rping: {e}\n{USAGE}\n{}", run::NET_USAGE);
            return ExitCode::from(2);
        }
    };
    let o = match parse(&args.rest) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rping: {e}\n{USAGE}\n{}", run::NET_USAGE);
            return ExitCode::from(2);
        }
    };
    match ping(&args, &o) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("rping: {e}");
            ExitCode::FAILURE
        }
    }
}

fn ping(args: &NetArgs, o: &Opts) -> std::io::Result<bool> {
    let (mut tap, mut stack) = args.open()?;
    let clock = Clock::new();
    let start = clock.now();
    let end = o.deadline.map(|d| start + d);
    let mut pinger = match o.target {
        Some(target) => {
            let h = stack.icmp_open().map_err(std::io::Error::other)?;
            println!(
                "PING {target} ({target}) {}({}) bytes of data.",
                o.size,
                o.size + 28
            );
            Some(Pinger {
                h,
                target,
                sent: 0,
                next_send: start,
                last_send: start,
                received: HashSet::new(),
                errors: 0,
                rtts: Vec::new(),
            })
        }
        None => {
            println!(
                "rping: answering on {} as {} ({})",
                args.dev, args.cfg.ip, args.cfg.mac
            );
            None
        }
    };
    let mut last_now = start;
    run::run(&mut tap, &mut stack, &clock, |stack, now| {
        last_now = now;
        if end.is_some_and(|e| now >= e) {
            return Step::Done;
        }
        let Some(p) = pinger.as_mut() else {
            return end.map_or(Step::Continue, Step::WakeAt);
        };
        p.drain(stack, o, now);
        let all_sent = o.count.is_some_and(|c| p.sent >= c);
        if !all_sent && now >= p.next_send {
            p.sent += 1;
            let data = payload(o.size, now);
            if let Err(e) =
                stack.icmp_send_echo(p.h, p.target, p.sent, o.ttl, &data)
            {
                println!("rping: {e}");
            }
            p.last_send = now;
            p.next_send = now + o.interval;
        }
        let all_sent = o.count.is_some_and(|c| p.sent >= c);
        if all_sent {
            let answered =
                p.received.len() + p.errors as usize >= usize::from(p.sent);
            if answered || now >= p.last_send + o.linger {
                return Step::Done;
            }
            return Step::WakeAt(p.last_send + o.linger);
        }
        let wake = end.map_or(p.next_send, |e| e.min(p.next_send));
        Step::WakeAt(wake)
    })?;
    let ok = match &pinger {
        Some(p) => {
            p.summary(last_now.since(start));
            !p.received.is_empty()
        }
        None => true,
    };
    if args.stats {
        run::report(&stack, clock.now());
    }
    Ok(ok)
}
