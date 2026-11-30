//! rconn: outgoing connections from every queue (chapter 15). Each
//! stack (one per NIC queue, `--dev xsk:IFACE:FIRST-LAST`) opens `-n`
//! connections to the server, at most `-k` at a time: connect, send the
//! request, read the first bytes of the answer, close. It counts the
//! connections that got an answer, and for each one works out, from the
//! NIC's RSS key and table, which queue its replies were hashed to. With
//! `--rss-ports on` (the default) the stack picks only ports that come
//! back to its own queue; with `off` it picks any port, and the replies
//! of most connections go to another stack, which knows nothing of them.

use rnet::dev::Rss;
use rnet::exec::{DevDriver, Executor, Net};
use rnet::run::{self, Clock, Lane};
use rnet::time::{Duration, Instant};
use rnet::{Error, SocketAddrV4};
use std::cell::RefCell;
use std::fmt::Write as _;
use std::process::ExitCode;
use std::rc::Rc;

const USAGE: &str = "usage: rconn [options] HOST PORT
  -n COUNT    connections per queue (100)
  -k COUNT    at most COUNT open at a time per queue (10)
  -e TEXT     the request (\\r and \\n understood; default: a Redis PING)
  -t SECS     give up on one connection after SECS seconds (2)
  -l          print a line per connection
  --delay MS  wait MS milliseconds after every queue's socket is open
              (gve resets its link at each zero-copy bind)
rnet options:";

#[derive(Clone)]
struct Opts {
    remote: SocketAddrV4,
    count: u32,
    parallel: u32,
    request: Vec<u8>,
    timeout: Duration,
    list: bool,
    delay: u32,
}

/// What one connection did.
struct Outcome {
    port: u16,
    answered: bool,
    err: Option<String>,
    micros: u64,
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let args = match run::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let o = match opts(&args.rest) {
        Ok(o) => o,
        Err(e) => return usage(&e),
    };
    let lanes = match args.lanes() {
        Ok(l) => l,
        Err(e) => return usage(&e),
    };
    // Only to say where each reply goes; the stacks have their own copy
    // when --rss-ports is on.
    let iface = args.dev.split(':').nth(1).unwrap_or("");
    let rss = Rss::read(iface).ok();
    let n = lanes.len();
    // Every stack opens its socket before any connects.
    let ready = std::sync::Barrier::new(n);
    let r = run::on_lanes(lanes, |l| lane(l, &o, rss.as_ref(), n, &ready));
    match r {
        Ok(v) => {
            let ok: u32 = v.iter().map(|x| x.0).sum();
            let all: u32 = v.iter().map(|x| x.1).sum();
            println!("rconn: {n} queues, {ok} of {all} connections answered");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rconn: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage(e: &str) -> ExitCode {
    eprintln!("rconn: {e}\n{USAGE}\n{}", run::NET_USAGE);
    ExitCode::from(2)
}

fn opts(rest: &[String]) -> Result<Opts, String> {
    let (mut host, mut port) = (None, None);
    let mut o = Opts {
        remote: SocketAddrV4::new([0, 0, 0, 0].into(), 0),
        count: 100,
        parallel: 10,
        request: b"*1\r\n$4\r\nPING\r\n".to_vec(),
        timeout: Duration::from_secs(2),
        list: false,
        delay: 0,
    };
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut num = || {
            it.next()
                .and_then(|v| v.parse::<u32>().ok())
                .ok_or(format!("{a} needs a number"))
        };
        match a.as_str() {
            "-n" => o.count = num()?,
            "-k" => o.parallel = num()?.max(1),
            "-t" => o.timeout = Duration::from_secs(u64::from(num()?)),
            "-l" => o.list = true,
            "--delay" => o.delay = num()?,
            "-e" => {
                let t = it.next().ok_or("-e needs text")?;
                o.request = t.replace("\\r", "\r").replace("\\n", "\n").into();
            }
            _ if host.is_none() => host = Some(a.parse().map_err(|_| "HOST")?),
            _ if port.is_none() => port = Some(a.parse().map_err(|_| "PORT")?),
            _ => return Err(format!("bad option {a}")),
        }
    }
    match (host, port) {
        (Some(h), Some(p)) => o.remote = SocketAddrV4::new(h, p),
        _ => return Err("HOST and PORT, please".into()),
    }
    Ok(o)
}

/// One queue's stack opens its connections; returns (answered, tried).
fn lane(
    l: &Lane,
    o: &Opts,
    rss: Option<&Rss>,
    lanes: usize,
    ready: &std::sync::Barrier,
) -> std::io::Result<(u32, u32)> {
    let opened = l.args.open();
    ready.wait();
    let (dev, stack) = opened?;
    std::thread::sleep(std::time::Duration::from_millis(o.delay.into()));
    let mut ex = Executor::new(DevDriver::new(dev, Clock::new()), stack);
    let net = ex.net();
    let done: Rc<RefCell<Vec<Outcome>>> = Rc::default();
    let next = Rc::new(RefCell::new(0u32));
    let shared = Rc::new(o.clone());
    for _ in 0..o.parallel.min(o.count) {
        let w = worker(net.clone(), shared.clone(), next.clone(), done.clone());
        net.spawn(w);
    }
    // The workers are tasks of their own; this one only waits for them.
    let all = async {
        while done.borrow().len() < o.count as usize {
            net.sleep(Duration::from_millis(10)).await;
        }
    };
    ex.block_on(all)?;
    let ip = l.args.cfg.ip;
    let done = done.borrow();
    let ours =
        |port: u16| rss.map(|r| r.queue(o.remote, SocketAddrV4::new(ip, port)));
    let mut out = String::new();
    let tag = if lanes > 1 {
        format!("rconn[{}]", l.queue)
    } else {
        "rconn".into()
    };
    let (mut ok, mut here, mut here_ok) = (0, 0, 0);
    let mut micros: Vec<u64> = Vec::new();
    for c in done.iter() {
        let q = ours(c.port);
        let home = q == Some(l.queue);
        ok += u32::from(c.answered);
        here += u32::from(home);
        here_ok += u32::from(home && c.answered);
        if c.answered {
            micros.push(c.micros);
        }
        if o.list {
            let q = q.map_or("?".into(), |q| q.to_string());
            let what = match (&c.err, c.answered) {
                (_, true) => format!("answered in {} us", c.micros),
                (Some(e), _) => e.clone(),
                (None, false) => "no answer".into(),
            };
            let _ =
                writeln!(out, "{tag}: port {} -> queue {q}: {what}", c.port);
        }
    }
    micros.sort_unstable();
    let median = micros.get(micros.len() / 2).copied().unwrap_or(0);
    let _ = write!(
        out,
        "{tag}: {} connections, {ok} answered (median {median} us)",
        done.len()
    );
    if rss.is_some() {
        let _ = write!(
            out,
            "; replies hashed to queue {}: {here}, of them answered \
             {here_ok}",
            l.queue
        );
    }
    println!("{out}");
    if l.args.stats {
        let now = net.now();
        net.with_stack(|s| run::report(s, now));
    }
    Ok((ok, done.len() as u32))
}

/// Takes connection numbers until all `count` are taken.
async fn worker(
    net: Net,
    o: Rc<Opts>,
    next: Rc<RefCell<u32>>,
    done: Rc<RefCell<Vec<Outcome>>>,
) {
    loop {
        {
            let mut n = next.borrow_mut();
            if *n >= o.count {
                return;
            }
            *n += 1;
        }
        let r = one(&net, &o).await;
        done.borrow_mut().push(r);
    }
}

async fn one(net: &Net, o: &Opts) -> Outcome {
    let start = net.now();
    let mut out = Outcome {
        port: 0,
        answered: false,
        err: None,
        micros: 0,
    };
    let s = match net.start_connect(o.remote) {
        Ok(s) => s,
        Err(e) => {
            out.err = Some(e.to_string());
            return out;
        }
    };
    out.port = s.info().map(|i| i.local.port()).unwrap_or(0);
    let talk = async {
        s.established().await?;
        s.write_all(&o.request).await?;
        let mut buf = [0u8; 512];
        match s.read(&mut buf).await? {
            0 => Err(Error::Closed),
            n => Ok(n),
        }
    };
    match net.timeout(o.timeout, talk).await {
        Some(Ok(_)) => {
            out.answered = true;
            out.micros = since(net.now(), start);
        }
        Some(Err(e)) => out.err = Some(e.to_string()),
        None => out.err = Some("no answer in time".into()),
    }
    // Closing politely matters less than the count; the stack sends the
    // FIN (or a RST for unread data) after the handle goes.
    drop(s);
    out
}

fn since(now: Instant, start: Instant) -> u64 {
    u64::try_from(now.since(start).as_micros()).unwrap_or(u64::MAX)
}
