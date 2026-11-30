//! kvring on rnet: the io_uring book's Redis-compatible server, reduced to
//! what runs on our socket API, one async task per client on chapter
//! 13's executor. The store and RESP are in lib.rs, shared with kvring-k.

use kvring::{MAX_PENDING, Store, execute_all};
use rnet::exec::{DevDriver, Executor, TcpStream};
use rnet::run::{self, Clock};
use rnet::time::Duration;
use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::pin::pin;
use std::process::ExitCode;
use std::rc::Rc;
use std::task::{Poll, Waker};

const USAGE: &str = "usage: kvring [options]
  -p PORT   port to listen on (6379, Redis's)
  -w SECS   stop after SECS seconds and print what was served (or when a
            client sends SHUTDOWN)
rnet options:";

#[derive(Default)]
struct Server {
    // One thread runs every task, and no task holds the borrow across an
    // .await, so a RefCell is all the locking the store needs.
    store: RefCell<Store>,
    clients: Cell<u64>,
    commands: Cell<u64>,
    /// The main task, waiting for a SHUTDOWN.
    quit: RefCell<Option<Waker>>,
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let args = match run::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let (mut port, mut secs) = (6379u16, None);
    let mut it = args.rest.iter();
    while let Some(a) = it.next() {
        let v = it.next().and_then(|v| v.parse::<u64>().ok());
        match (a.as_str(), v) {
            ("-p", Some(p)) if p > 0 && p < 65536 => port = p as u16,
            ("-w", Some(s)) => secs = Some(Duration::from_secs(s)),
            _ => return usage(&format!("bad option {a}")),
        }
    }
    match serve(&args, port, secs) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kvring: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage(e: &str) -> ExitCode {
    eprintln!("kvring: {e}\n{USAGE}\n{}", run::NET_USAGE);
    ExitCode::from(2)
}

fn serve(
    args: &run::NetArgs,
    port: u16,
    secs: Option<Duration>,
) -> std::io::Result<()> {
    let (dev, stack) = args.open()?;
    let mut ex = Executor::new(DevDriver::new(dev, Clock::new()), stack);
    let net = ex.net();
    let srv = Rc::new(Server::default());
    let l = net.listen(port, 511).map_err(std::io::Error::other)?;
    println!("kvring: listening on {}:{port}", args.cfg.ip);
    let accept_loop = async {
        loop {
            let s = match l.accept().await {
                Ok(s) => s,
                Err(e) => return Err::<(), rnet::Error>(e),
            };
            srv.clients.set(srv.clients.get() + 1);
            net.spawn(client(s, srv.clone()));
        }
    };
    // Accept until a client sends SHUTDOWN (or the time is up).
    let mut accept_loop = pin!(accept_loop);
    let until_shutdown = poll_fn(|cx| {
        if srv.store.borrow().shutdown {
            return Poll::Ready(Ok(()));
        }
        *srv.quit.borrow_mut() = Some(cx.waker().clone());
        accept_loop.as_mut().poll(cx)
    });
    let r = match secs {
        Some(d) => ex.block_on(net.timeout(d, until_shutdown))?,
        None => Some(ex.block_on(until_shutdown)?),
    };
    if let Some(Err(e)) = r {
        return Err(std::io::Error::other(e));
    }
    println!(
        "kvring: {} clients, {} commands, {} keys",
        srv.clients.get(),
        srv.commands.get(),
        srv.store.borrow().len()
    );
    if args.stats {
        println!("executor: {}", ex.stats());
        let now = net.now();
        net.with_stack(|s| run::report(s, now));
    }
    Ok(())
}

/// One client: read, run every whole command, send the replies, repeat.
async fn client(s: TcpStream, srv: Rc<Server>) {
    let mut buf = vec![0u8; 16384];
    let mut have = 0;
    let mut out = Vec::with_capacity(16384);
    loop {
        if have == buf.len() {
            if buf.len() >= MAX_PENDING {
                let _ = s.write_all(b"-ERR request too large\r\n").await;
                return;
            }
            buf.resize(buf.len() * 2, 0);
        }
        match s.read(&mut buf[have..]).await {
            Ok(n) if n > 0 => have += n,
            _ => return, // the client closed, or the connection broke
        }
        let r =
            execute_all(&buf[..have], &mut srv.store.borrow_mut(), &mut out);
        match r {
            Ok((used, n)) => {
                srv.commands.set(srv.commands.get() + n as u64);
                buf.copy_within(used..have, 0);
                have -= used;
                if srv.store.borrow().shutdown {
                    if let Some(w) = srv.quit.take() {
                        w.wake();
                    }
                    return;
                }
            }
            Err(e) => {
                out.extend_from_slice(format!("-ERR {e}\r\n").as_bytes());
                let _ = s.write_all(&out).await;
                return;
            }
        }
        // All the replies to one read go out with one write.
        if !out.is_empty() {
            if s.write_all(&out).await.is_err() {
                return;
            }
            out.clear();
        }
    }
}
