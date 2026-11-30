//! rhttpd: a small HTTP/1.1 server on rnet, one async task per
//! connection on chapter 13's executor. The HTTP itself is in lib.rs,
//! shared with rhttpd-k, the same server on the kernel's sockets.

use rhttpd::{DateCache, Page, serve_buffer, site};
use rnet::exec::{DevDriver, Executor, Net, TcpStream};
use rnet::run::{self, Clock};
use rnet::time::Duration;
use std::cell::{Cell, RefCell};
use std::process::ExitCode;
use std::rc::Rc;

const USAGE: &str = "usage: rhttpd [options]
  -p PORT      port to listen on (80; rnet needs no root for it)
  --idle SECS  close a keep-alive connection idle this long (75, nginx's)
  -w SECS      stop after SECS seconds and print what was served
rnet options:";

/// How long a connection we close keeps reading what the client still
/// sends, so that our response is not destroyed by a reset (RFC 9112
/// 9.6; nginx calls it lingering_close).
const LINGER: Duration = Duration::from_secs(2);

struct Server {
    site: Vec<Page>,
    date: RefCell<DateCache>,
    idle: Duration,
    connections: Cell<u64>,
    requests: Cell<u64>,
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let args = match run::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let (mut port, mut idle, mut secs) = (80u16, 75u64, None);
    let mut it = args.rest.iter();
    while let Some(a) = it.next() {
        let v = it.next().and_then(|v| v.parse::<u64>().ok());
        match (a.as_str(), v) {
            ("-p", Some(p)) if p > 0 && p < 65536 => port = p as u16,
            ("--idle", Some(s)) => idle = s,
            ("-w", Some(s)) => secs = Some(Duration::from_secs(s)),
            _ => return usage(&format!("bad option {a}")),
        }
    }
    let lanes = match args.lanes() {
        Ok(l) => l,
        Err(e) => return usage(&e),
    };
    let n = lanes.len();
    // Chapter 15: one thread, device, stack and executor per NIC queue,
    // sharing nothing; each listens on the same port of the same address.
    let idle = Duration::from_secs(idle);
    let served = run::on_lanes(lanes, |l| {
        serve(&l.args, port, idle, secs, (n > 1).then_some(l.queue))
    });
    match served {
        Ok(v) if n > 1 => {
            let (c, r) = v.iter().fold((0, 0), |a, x| (a.0 + x.0, a.1 + x.1));
            println!("rhttpd: {n} queues, {c} connections, {r} requests");
            ExitCode::SUCCESS
        }
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rhttpd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage(e: &str) -> ExitCode {
    eprintln!("rhttpd: {e}\n{USAGE}\n{}", run::NET_USAGE);
    ExitCode::from(2)
}

fn serve(
    args: &run::NetArgs,
    port: u16,
    idle: Duration,
    secs: Option<Duration>,
    queue: Option<u32>,
) -> std::io::Result<(u64, u64)> {
    let (dev, stack) = args.open()?;
    // With several queues, every line says which one: "rhttpd[2]: ...".
    let me = match queue {
        None => "rhttpd".to_string(),
        Some(q) => format!("rhttpd[{q}]"),
    };
    let mut ex = Executor::new(DevDriver::new(dev, Clock::new()), stack);
    let net = ex.net();
    let srv = Rc::new(Server {
        site: site(),
        date: RefCell::new(DateCache::default()),
        idle,
        connections: Cell::new(0),
        requests: Cell::new(0),
    });
    let l = net.listen(port, 511).map_err(std::io::Error::other)?;
    println!("{me}: listening on {}:{port}", args.cfg.ip);
    let accept_loop = async {
        loop {
            let s = match l.accept().await {
                Ok(s) => s,
                Err(e) => return Err::<(), rnet::Error>(e),
            };
            srv.connections.set(srv.connections.get() + 1);
            net.spawn(connection(net.clone(), s, srv.clone()));
        }
    };
    let r: Option<Result<(), rnet::Error>> = match secs {
        Some(d) => ex.block_on(net.timeout(d, accept_loop))?,
        None => Some(ex.block_on(accept_loop)?),
    };
    if let Some(Err(e)) = r {
        return Err(std::io::Error::other(e));
    }
    let (c, r) = (srv.connections.get(), srv.requests.get());
    if args.stats {
        // One print! per stack, so the stacks' reports stay whole.
        print!(
            "{me}: {c} connections, {r} requests\nexecutor: {}\n",
            ex.stats()
        );
        let now = net.now();
        net.with_stack(|s| run::report(s, now));
    } else {
        println!("{me}: {c} connections, {r} requests");
    }
    Ok((c, r))
}

/// One connection: read, answer every whole request, repeat.
async fn connection(net: Net, s: TcpStream, srv: Rc<Server>) {
    let mut buf = vec![0u8; 16384];
    let mut have = 0;
    let mut out = Vec::with_capacity(16384);
    loop {
        // serve_buffer refuses heads over 8 KiB and bodies over 1 MiB, so
        // this stops growing.
        if have == buf.len() {
            buf.resize(buf.len() * 2, 0);
        }
        let n = match net.timeout(srv.idle, s.read(&mut buf[have..])).await {
            Some(Ok(n)) if n > 0 => n,
            // Idle too long, the client closed, or the connection broke.
            _ => return,
        };
        have += n;
        let done = {
            let mut date = srv.date.borrow_mut();
            serve_buffer(&buf[..have], &srv.site, date.now(), &mut out)
        };
        srv.requests.set(srv.requests.get() + done.answered as u64);
        buf.copy_within(done.used..have, 0);
        have -= done.used;
        if !out.is_empty() {
            if s.write_all(&out).await.is_err() {
                return;
            }
            out.clear();
        }
        if !done.open {
            linger(&net, s).await;
            return;
        }
    }
}

/// Our FIN, then whatever the client still sends is read and dropped
/// until it closes too, or for at most `LINGER`.
async fn linger(net: &Net, s: TcpStream) {
    if s.shutdown().is_err() {
        return;
    }
    let mut buf = [0u8; 4096];
    let drain = async {
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    };
    net.timeout(LINGER, drain).await;
}
