//! rdns: a DNS client on rnet. Sends one question over UDP, retries on
//! silence, prints the answers the way dig's answer section does.

mod dns;

use rnet::rng::Rng;
use rnet::run::{self, Clock, Step};
use rnet::time::{Duration, Instant};
use rnet::{Error, Ipv4Addr, SocketAddrV4};
use std::process::ExitCode;

const USAGE: &str = "usage: rdns [options] NAME
  -s SERVER   resolver to ask (169.254.169.254, Google Cloud's)
  -p PORT     resolver's port (53)
  -t TYPE     A, AAAA, MX, NS, CNAME, PTR or TXT (A)
  -T SECS     wait this long for an answer before asking again (2)
  -r TRIES    questions to send before giving up (3)
rnet options:";

struct Opts {
    server: SocketAddrV4,
    qtype: u16,
    timeout: Duration,
    tries: u32,
    name: String,
}

fn parse(rest: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        server: SocketAddrV4::new(Ipv4Addr::new(169, 254, 169, 254), 53),
        qtype: dns::TYPE_A,
        timeout: Duration::from_secs(2),
        tries: 3,
        name: String::new(),
    };
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let v = || format!("{a} needs a value");
        match a.as_str() {
            "-s" => {
                let s = it.next().ok_or_else(v)?;
                let ip = s.parse().map_err(|_| format!("bad server {s}"))?;
                o.server.set_ip(ip);
            }
            "-p" => {
                let p = it.next().and_then(|p| p.parse().ok()).ok_or_else(v)?;
                o.server.set_port(p);
            }
            "-t" => {
                let t = it.next().ok_or_else(v)?;
                o.qtype = dns::type_from_name(t)
                    .ok_or(format!("unknown type {t}"))?;
            }
            "-T" => {
                let s = it.next().and_then(|s| s.parse().ok()).ok_or_else(v)?;
                o.timeout = Duration::from_secs(s);
            }
            "-r" => {
                o.tries =
                    it.next().and_then(|s| s.parse().ok()).ok_or_else(v)?;
            }
            n if o.name.is_empty() && !n.starts_with('-') => o.name = n.into(),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if o.name.is_empty() {
        return Err("no NAME".into());
    }
    Ok(o)
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let args = match run::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("rdns: {e}\n{USAGE}\n{}", run::NET_USAGE);
            return ExitCode::from(2);
        }
    };
    let o = match parse(&args.rest) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rdns: {e}\n{USAGE}\n{}", run::NET_USAGE);
            return ExitCode::from(2);
        }
    };
    match resolve(&args, &o) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("rdns: {e}");
            ExitCode::FAILURE
        }
    }
}

enum Outcome {
    Answer(dns::Response, Duration),
    Failed(String),
}

fn resolve(args: &run::NetArgs, o: &Opts) -> std::io::Result<bool> {
    let (mut tap, mut stack) = args.open()?;
    let sock = stack.udp_bind(0).map_err(std::io::Error::other)?;
    let port = stack.udp_local_port(sock).map_err(std::io::Error::other)?;
    // The ID and our port are what an off-path attacker must guess to
    // slip us a forged answer, so both come from the random seed.
    let id = Rng::new(args.cfg.seed ^ 0x0064_6e73).next_u16();
    let Some(q) = dns::query(id, &o.name, o.qtype) else {
        eprintln!("rdns: bad name {}", o.name);
        return Ok(false);
    };
    println!(
        ";; {}? {} id {id} from {}:{port} to {}",
        dns::type_name(o.qtype),
        o.name,
        args.cfg.ip,
        o.server
    );
    let clock = Clock::new();
    let mut sent = 0;
    let mut sent_at = Instant::ZERO;
    let mut outcome = None;
    let mut buf = vec![0u8; 65536];
    run::run(&mut tap, &mut stack, &clock, |stack, now| {
        loop {
            match stack.udp_recv_from(sock, &mut buf) {
                Ok((n, from)) if from == o.server => {
                    match dns::parse(&buf[..n]) {
                        Some(r) if r.id == id => {
                            outcome = Some(Outcome::Answer(r, now - sent_at));
                            return Step::Done;
                        }
                        _ => println!(";; ignored {n} bytes from {from}"),
                    }
                }
                Ok((n, from)) => println!(";; ignored {n} bytes from {from}"),
                Err(Error::WouldBlock) => break,
                Err(e) => {
                    outcome = Some(Outcome::Failed(e.to_string()));
                    return Step::Done;
                }
            }
        }
        if sent == 0 || now >= sent_at + o.timeout {
            if sent == o.tries {
                outcome = Some(Outcome::Failed(format!(
                    "no answer after {} tries",
                    o.tries
                )));
                return Step::Done;
            }
            if let Err(e) = stack.udp_send_to(sock, o.server, &q) {
                outcome = Some(Outcome::Failed(e.to_string()));
                return Step::Done;
            }
            sent += 1;
            sent_at = now;
            if sent > 1 {
                println!(";; no answer, asking again ({sent}/{})", o.tries);
            }
        }
        Step::WakeAt(sent_at + o.timeout)
    })?;
    let ok = match outcome {
        Some(Outcome::Answer(r, rtt)) => {
            println!(
                ";; answer in {:.3} ms: {}, {} records{}",
                rtt.as_micros() as f64 / 1000.0,
                dns::rcode_name(r.rcode),
                r.answers.len(),
                if r.truncated { " (truncated)" } else { "" }
            );
            for a in &r.answers {
                println!(
                    "{}\t{}\tIN\t{}\t{}",
                    a.name,
                    a.ttl,
                    dns::type_name(a.rtype),
                    a.data
                );
            }
            r.rcode == 0
        }
        Some(Outcome::Failed(e)) => {
            println!(";; {e}");
            false
        }
        None => false,
    };
    if args.stats {
        run::report(&stack, clock.now());
    }
    Ok(ok)
}
