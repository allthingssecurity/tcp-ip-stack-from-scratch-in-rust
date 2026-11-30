//! recho: the echo service (RFC 862) on rnet. Every UDP datagram that
//! arrives on the port goes back to its sender unchanged; with `-t`, so
//! does every byte of every TCP connection to the port.

use rnet::run::{self, Clock, Step};
use rnet::time::Duration;
use std::process::ExitCode;

const USAGE: &str = "usage: recho [options]
  -p PORT   UDP port to echo on (7)
  -t        echo on TCP too, on the same port
  -w SECS   stop after SECS seconds
  -q        do not print a line per datagram
rnet options:";

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let args = match run::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("recho: {e}\n{USAGE}\n{}", run::NET_USAGE);
            return ExitCode::from(2);
        }
    };
    let (mut port, mut secs, mut quiet, mut tcp) = (7u16, None, false, false);
    let mut it = args.rest.iter();
    while let Some(a) = it.next() {
        let v = match a.as_str() {
            "-q" => {
                quiet = true;
                continue;
            }
            "-t" => {
                tcp = true;
                continue;
            }
            "-p" | "-w" => it.next().and_then(|v| v.parse::<u64>().ok()),
            _ => None,
        };
        match (a.as_str(), v) {
            ("-p", Some(p)) if p > 0 && p < 65536 => port = p as u16,
            ("-w", Some(s)) => secs = Some(Duration::from_secs(s)),
            _ => {
                eprintln!("recho: bad option {a}\n{USAGE}\n{}", run::NET_USAGE);
                return ExitCode::from(2);
            }
        }
    }
    let lanes = match args.lanes() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("recho: {e}");
            return ExitCode::from(2);
        }
    };
    // Chapter 15: one thread and one stack per NIC queue.
    let n = lanes.len();
    let r = run::on_lanes(lanes, |l| {
        let q = (n > 1).then_some(l.queue);
        serve(&l.args, port, secs, quiet, tcp, q)
    });
    match r {
        Ok(v) if n > 1 => {
            let total: u64 = v.iter().sum();
            println!("recho: {n} queues, echoed {total} datagrams");
            ExitCode::SUCCESS
        }
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("recho: {e}");
            ExitCode::FAILURE
        }
    }
}

fn serve(
    args: &run::NetArgs,
    port: u16,
    secs: Option<Duration>,
    quiet: bool,
    tcp: bool,
    queue: Option<u32>,
) -> std::io::Result<u64> {
    let (mut tap, mut stack) = args.open()?;
    let me = match queue {
        None => "recho".to_string(),
        Some(q) => format!("recho[{q}]"),
    };
    let sock = stack.udp_bind(port).map_err(std::io::Error::other)?;
    println!("{me}: echoing UDP on {}:{port}", args.cfg.ip);
    let listener = if tcp {
        let l = stack.tcp_listen(port, 16).map_err(std::io::Error::other)?;
        println!("{me}: echoing TCP on {}:{port}", args.cfg.ip);
        Some(l)
    } else {
        None
    };
    let mut conns: Vec<TcpEcho> = Vec::new();
    let clock = Clock::new();
    let end = secs.map(|s| clock.now() + s);
    let mut buf = vec![0u8; 65536];
    let mut echoed = 0u64;
    run::run(&mut tap, &mut stack, &clock, |stack, now| {
        loop {
            match stack.udp_recv_from(sock, &mut buf) {
                Ok((n, from)) => {
                    if !quiet {
                        println!("recho: {n} bytes from {from}");
                    }
                    match stack.udp_send_to(sock, from, &buf[..n]) {
                        Ok(()) => echoed += 1,
                        Err(e) => println!("recho: reply to {from}: {e}"),
                    }
                }
                Err(rnet::Error::WouldBlock) => break,
                // An ICMP error for one of our replies: say so, go on.
                Err(e) => println!("recho: {e}"),
            }
        }
        if let Some(l) = listener {
            tcp_echo(stack, l, &mut conns, &mut buf, quiet);
        }
        match end {
            Some(e) if now >= e => Step::Done,
            Some(e) => Step::WakeAt(e),
            None => Step::Continue,
        }
    })?;
    println!("{me}: echoed {echoed} datagrams");
    if args.stats {
        run::report(&stack, clock.now());
    }
    Ok(echoed)
}

/// One TCP connection: what came in and has not gone back out yet.
struct TcpEcho {
    h: rnet::TcpHandle,
    pending: Vec<u8>,
    eof: bool,
}

/// Accepts new connections and echoes on all of them. When the client
/// closes its side, we finish echoing and close ours.
fn tcp_echo(
    stack: &mut rnet::Stack,
    l: rnet::TcpHandle,
    conns: &mut Vec<TcpEcho>,
    buf: &mut [u8],
    quiet: bool,
) {
    while let Ok(h) = stack.tcp_accept(l) {
        if let (false, Ok(i)) = (quiet, stack.tcp_info(h)) {
            println!("recho: TCP connection from {}", i.remote);
        }
        conns.push(TcpEcho {
            h,
            pending: Vec::new(),
            eof: false,
        });
    }
    conns.retain_mut(|c| {
        while c.pending.len() < buf.len() {
            match stack.tcp_recv(c.h, buf) {
                Ok(0) => {
                    c.eof = true;
                    break;
                }
                Ok(n) => {
                    if !quiet {
                        println!("recho: {n} bytes on TCP");
                    }
                    c.pending.extend_from_slice(&buf[..n]);
                }
                Err(rnet::Error::WouldBlock) => break,
                Err(e) => {
                    println!("recho: {e}");
                    let _ = stack.tcp_close(c.h);
                    return false;
                }
            }
        }
        if let Ok(n) = stack.tcp_send(c.h, &c.pending) {
            c.pending.drain(..n);
        }
        if c.eof && c.pending.is_empty() {
            let _ = stack.tcp_close(c.h);
            return false;
        }
        true
    });
}
