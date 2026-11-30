//! rblind: plays the blind attacker of RFC 5961 against a real TCP. It
//! opens a connection to an echo server, then sends segments the server
//! cannot tell from an off-path attacker's lucky guesses (RSTs and SYNs
//! inside the window, data with an ACK far in the past) and counts what
//! comes back. Because rblind owns the connection it knows the numbers an
//! attacker would have to guess: the server's RCV.NXT is our SND.NXT.

use rnet::run::{self, Clock, Step};
use rnet::tcp::segment::{ACK, PSH, RST, SYN};
use rnet::tcp::{Inject, Seq, State};
use rnet::time::{Duration, Instant};
use rnet::{SocketAddrV4, Stack, TcpHandle};
use std::process::ExitCode;

const USAGE: &str = "usage: rblind [options] HOST PORT
  -g MS     time between the segments of a burst (10)
  -n COUNT  segments in the rate-limit bursts (20)
rnet options:";

/// One experiment: `count` copies of a segment, `gap` apart.
struct Probe {
    what: &'static str,
    flags: u8,
    /// Sequence number: the server's RCV.NXT plus this.
    seq_off: u32,
    /// ACK field: the server's SND.UNA minus this (0: exactly SND.UNA).
    ack_back: u32,
    data: &'static [u8],
    count: u32,
    gap: Duration,
}

fn probes(n: u32, gap: Duration) -> Vec<Probe> {
    let p = |what, flags, seq_off, count, gap| Probe {
        what,
        flags,
        seq_off,
        ack_back: 0,
        data: b"",
        count,
        gap,
    };
    let one = Duration::from_millis(600);
    vec![
        p("RST, SEQ = RCV.NXT + 1000", RST, 1000, 1, one),
        p(
            "RST, SEQ = RCV.NXT + 10^9 (outside the window)",
            RST,
            1 << 30,
            1,
            one,
        ),
        p("SYN, SEQ = RCV.NXT + 5", SYN, 5, 1, one),
        Probe {
            what: "data, SEQ = RCV.NXT, ACK = SND.UNA - 2^20",
            flags: ACK | PSH,
            seq_off: 0,
            ack_back: 1 << 20,
            data: b"injected\n",
            count: 1,
            gap: one,
        },
        p("RST, SEQ = RCV.NXT + 1000, burst", RST, 1000, n, gap),
        p("RST, SEQ = RCV.NXT + 1000, slower", RST, 1000, n, 10 * gap),
        p("RST, SEQ = RCV.NXT (exact)", RST, 0, 1, one),
    ]
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let fail = |e: &str| {
        eprintln!("rblind: {e}\n{USAGE}\n{}", run::NET_USAGE);
        ExitCode::from(2)
    };
    let args = match run::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => return fail(&e),
    };
    let (mut n, mut gap, mut pos) = (20, 10, Vec::new());
    let mut it = args.rest.iter();
    while let Some(a) = it.next() {
        let v = || it.clone().next().and_then(|v| v.parse::<u32>().ok());
        match a.as_str() {
            "-n" | "-g" => {
                let Some(x) = v() else {
                    return fail("needs a number");
                };
                it.next();
                if a == "-n" {
                    n = x.max(1);
                } else {
                    gap = x;
                }
            }
            p => pos.push(p.to_string()),
        }
    }
    let [host, port] = pos.as_slice() else {
        return fail("need HOST PORT");
    };
    let (Ok(ip), Ok(port)) = (host.parse(), port.parse()) else {
        return fail("bad HOST or PORT");
    };
    let gap = Duration::from_millis(u64::from(gap));
    match attack(&args, SocketAddrV4::new(ip, port), probes(n, gap)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rblind: {e}");
            ExitCode::FAILURE
        }
    }
}

enum Phase {
    Connecting,
    /// Waiting for the server to echo our first line.
    Hello,
    /// Sending probe `i`: `sent` of its copies are out.
    Probe {
        i: usize,
        sent: u32,
        next: Instant,
    },
    /// Probe `i` is out; count what came back until `until`.
    Listen {
        i: usize,
        until: Instant,
    },
    /// All probes done: is the connection still there?
    Check,
    Final {
        until: Instant,
    },
}

fn segs_in(stack: &Stack, h: TcpHandle) -> u64 {
    stack.tcp_info(h).map_or(0, |i| i.counters.segs_in)
}

fn attack(
    args: &run::NetArgs,
    to: SocketAddrV4,
    probes: Vec<Probe>,
) -> std::io::Result<()> {
    let (mut tap, mut stack) = args.open()?;
    let h = stack.tcp_connect(0, to).map_err(std::io::Error::other)?;
    let clock = Clock::new();
    let mut phase = Phase::Connecting;
    let mut before = 0;
    let mut buf = [0u8; 4096];
    let mut echoed = Vec::new();
    run::run(&mut tap, &mut stack, &clock, |stack, now| {
        while let Ok(n) = stack.tcp_recv(h, &mut buf) {
            if n == 0 {
                break;
            }
            echoed.extend_from_slice(&buf[..n]);
        }
        if let Ok(Some(e)) = stack.tcp_error(h) {
            println!("rblind: connection: {e}");
            return Step::Done;
        }
        loop {
            match phase {
                Phase::Connecting => {
                    if stack.tcp_state(h) != Ok(State::Established) {
                        return Step::Continue;
                    }
                    let _ = stack.tcp_send(h, b"hello\n");
                    phase = Phase::Hello;
                }
                Phase::Hello => {
                    if !echoed.ends_with(b"hello\n") {
                        return Step::Continue;
                    }
                    println!("rblind: connected, echo works");
                    echoed.clear();
                    phase = Phase::Probe {
                        i: 0,
                        sent: 0,
                        next: now,
                    };
                }
                Phase::Probe { i, sent, next } => {
                    if now < next {
                        return Step::WakeAt(next);
                    }
                    let p = &probes[i];
                    if sent == 0 {
                        before = segs_in(stack, h);
                    }
                    let info = stack.tcp_info(h).unwrap();
                    let seg = Inject {
                        seq: info.snd_nxt + p.seq_off,
                        ack: Seq(info.rcv_nxt.0.wrapping_sub(p.ack_back)),
                        flags: p.flags,
                        window: 512,
                        data: p.data.to_vec(),
                    };
                    let _ = stack.tcp_inject(h, seg);
                    let sent = sent + 1;
                    phase = if sent < p.count {
                        Phase::Probe {
                            i,
                            sent,
                            next: now + p.gap,
                        }
                    } else {
                        Phase::Listen {
                            i,
                            until: now + Duration::from_millis(600),
                        }
                    };
                    return Step::WakeAt(now + Duration::from_millis(1));
                }
                Phase::Listen { i, until } => {
                    if now < until {
                        return Step::WakeAt(until);
                    }
                    let p = &probes[i];
                    let got = segs_in(stack, h) - before;
                    println!(
                        "rblind: {} x{}: {got} segment(s) back",
                        p.what, p.count
                    );
                    if !echoed.is_empty() {
                        let text = String::from_utf8_lossy(&echoed);
                        println!("rblind: the server echoed {text:?}");
                        echoed.clear();
                    }
                    if i + 1 == probes.len() {
                        phase = Phase::Check;
                        continue;
                    }
                    phase = Phase::Probe {
                        i: i + 1,
                        sent: 0,
                        next: now,
                    };
                }
                Phase::Check => {
                    let _ = stack.tcp_send(h, b"still there?\n");
                    let until = now + Duration::from_millis(600);
                    phase = Phase::Final { until };
                }
                Phase::Final { until } => {
                    if now < until {
                        return Step::WakeAt(until);
                    }
                    // A reset would have ended the loop at the top.
                    if echoed.ends_with(b"still there?\n") {
                        println!("rblind: connection still open");
                    } else {
                        println!("rblind: no answer");
                    }
                    let _ = stack.tcp_abort(h);
                    return Step::Done;
                }
            }
        }
    })?;
    if args.stats {
        run::report(&stack, clock.now());
    }
    Ok(())
}
